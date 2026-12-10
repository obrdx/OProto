// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/obrdx/OProto/pkg/oproto"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

const (
	// maxZeroCopyChunk fits inside OProto's maximum dynamic record size (65400 B)
	// after the 8-byte OProto DATA frame header, enabling single-record in-place
	// AES-GCM sealing without splitting or copying.
	maxZeroCopyChunk = 65392
	copyBufSize      = 64 << 10
	extraTailPad     = 256
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

// Stream relays bidirectional TCP streams between local and remote using
// OProto's zero-copy record/buffer paths whenever either side is *oproto.TCPFlow,
// falling back to pooled 64 KiB buffers for generic net.Conn (e.g. QUIC streams).
func Stream(ctx context.Context, local, remote net.Conn) (upBytes, downBytes int64) {
	TuneTCPConn(local, DefaultSocketBuffer)
	TuneTCPConn(remote, DefaultSocketBuffer)

	stop := context.AfterFunc(ctx, func() {
		_ = local.Close()
		_ = remote.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var err error
		upBytes, err = copyOneWay(remote, local)
		finishHalfClose(remote, local, err)
	}()
	var err error
	downBytes, err = copyOneWay(local, remote)
	finishHalfClose(local, remote, err)
	wg.Wait()
	return upBytes, downBytes
}

func finishHalfClose(dst, src net.Conn, err error) {
	if err != nil {
		_ = dst.Close()
		_ = src.Close()
		return
	}
	if half, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
		return
	}
	_ = dst.Close()
}

func copyOneWay(dst, src net.Conn) (int64, error) {
	srcFlow, srcIsFlow := src.(*oproto.TCPFlow)
	dstFlow, dstIsFlow := dst.(*oproto.TCPFlow)

	switch {
	case srcIsFlow && dstIsFlow:
		return copyFlowToFlow(dstFlow, srcFlow)
	case srcIsFlow:
		return copyFlowToConn(dst, srcFlow)
	case dstIsFlow:
		return copyConnToFlow(dstFlow, src)
	default:
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		return io.CopyBuffer(dst, src, *bp)
	}
}

type batchReadWaiter interface {
	N.ReadWaiter
	WaitReadBuffers() ([]*buf.Buffer, error)
}

// copyFlowToConn drains queued zero-copy decrypted chunks from *oproto.TCPFlow
// under a single lock and writes them via net.Buffers.WriteTo (writev(2)).
func copyFlowToConn(dst net.Conn, src *oproto.TCPFlow) (int64, error) {
	rawWaiter, ok := src.CreateReadWaiter()
	if !ok {
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		return io.CopyBuffer(dst, src, *bp)
	}
	rawWaiter.InitializeReadWaiter(N.ReadWaitOptions{})
	waiter, hasBatch := rawWaiter.(batchReadWaiter)

	var (
		total int64
		iov   net.Buffers
	)
	for {
		var (
			chunks []*buf.Buffer
			err    error
		)
		if hasBatch {
			chunks, err = waiter.WaitReadBuffers()
		} else {
			var one *buf.Buffer
			one, err = rawWaiter.WaitReadBuffer()
			if one != nil {
				chunks = []*buf.Buffer{one}
			}
		}
		if len(chunks) > 0 {
			iov = iov[:0]
			for _, c := range chunks {
				if !c.IsEmpty() {
					iov = append(iov, c.Bytes())
				}
			}
			var werr error
			if len(iov) > 0 {
				var written int64
				written, werr = iov.WriteTo(dst)
				total += written
			}
			for _, c := range chunks {
				c.Release()
			}
			if werr != nil {
				return total, werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
}

// copyConnToFlow reads directly into pooled sing buffers with exact OProto
// front/rear headroom so TCPFlow.WriteBuffer seals AES-GCM in-place with zero copy.
func copyConnToFlow(dst *oproto.TCPFlow, src net.Conn) (int64, error) {
	front := dst.FrontHeadroom()
	rear := dst.RearHeadroom()
	allocSize := front + maxZeroCopyChunk + rear + extraTailPad

	var total int64
	for {
		b := buf.NewSize(allocSize)
		b.Resize(front, 0)
		n, rerr := src.Read(b.FreeBytes()[:maxZeroCopyChunk])
		if n > 0 {
			b.Truncate(n)
			total += int64(n)
			if werr := dst.WriteBuffer(b); werr != nil {
				return total, werr
			}
		} else {
			b.Release()
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

// copyFlowToFlow forwards zero-copy buffers directly between two OProto TCPFlows
// with headroom reserved on the reader so the outbound seals in-place.
func copyFlowToFlow(dst, src *oproto.TCPFlow) (int64, error) {
	rawWaiter, ok := src.CreateReadWaiter()
	if !ok {
		return copyConnToFlow(dst, src)
	}
	rawWaiter.InitializeReadWaiter(N.ReadWaitOptions{
		FrontHeadroom: dst.FrontHeadroom(),
		RearHeadroom:  dst.RearHeadroom() + extraTailPad,
	})
	waiter, hasBatch := rawWaiter.(batchReadWaiter)
	var total int64
	for {
		var (
			chunks []*buf.Buffer
			err    error
		)
		if hasBatch {
			chunks, err = waiter.WaitReadBuffers()
		} else {
			var one *buf.Buffer
			one, err = rawWaiter.WaitReadBuffer()
			if one != nil {
				chunks = []*buf.Buffer{one}
			}
		}
		for i, c := range chunks {
			n := int64(c.Len())
			if werr := dst.WriteBuffer(c); werr != nil {
				for _, rest := range chunks[i+1:] {
					rest.Release()
				}
				return total, werr
			}
			total += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
}
