package mydispatcher

import (
	"context"
	"io"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/quic"
)

func TestGuardQUICSniffer(t *testing.T) {
	ctx := context.Background()
	header := new(quic.SniffHeader)

	t.Run("normal result", func(t *testing.T) {
		sniff := guardQUICSniffer(func(payload []byte) (*quic.SniffHeader, error) {
			if string(payload) != "payload" {
				t.Fatalf("unexpected payload: %q", payload)
			}
			return header, nil
		})
		result, err := sniff(ctx, []byte("payload"))
		if result != header || err != nil {
			t.Fatalf("got (%v, %v), want (%p, nil)", result, err, header)
		}
	})

	t.Run("ordinary error", func(t *testing.T) {
		sniff := guardQUICSniffer(func([]byte) (*quic.SniffHeader, error) {
			return nil, io.ErrUnexpectedEOF
		})
		if _, err := sniff(ctx, nil); err != io.ErrUnexpectedEOF {
			t.Fatalf("got %v, want %v", err, io.ErrUnexpectedEOF)
		}
	})

	t.Run("panic allows other sniffers", func(t *testing.T) {
		sniff := guardQUICSniffer(func([]byte) (*quic.SniffHeader, error) {
			panic("synthetic parser failure")
		})
		result, err := sniff(ctx, nil)
		if result != nil || err != common.ErrNoClue {
			t.Fatalf("got (%v, %v), want (nil, %v)", result, err, common.ErrNoClue)
		}
		dispatcher := &Sniffer{sniffer: []protocolSnifferWithMetadata{
			{protocolSniffer: sniff, network: net.Network_UDP},
			{protocolSniffer: func(context.Context, []byte) (SniffResult, error) {
				return header, nil
			}, network: net.Network_UDP},
		}}
		result, err = dispatcher.Sniff(ctx, nil, net.Network_UDP)
		if result != header || err != nil {
			t.Fatalf("got (%v, %v), want fallback result (%p, nil)", result, err, header)
		}
	})
}
