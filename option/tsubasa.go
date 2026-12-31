package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

type TsubasaFECOptions struct {
	Enabled        bool               `json:"enabled,omitempty"`
	MaxGen         int                `json:"max_gen,omitempty"`
	MinRedundancy  int                `json:"min_redundancy,omitempty"`
	MaxRedundancy  int                `json:"max_redundancy,omitempty"`
	ResidualTarget float64            `json:"residual_target,omitempty"`
	FlushInterval  badoption.Duration `json:"flush_interval,omitempty"`
	AdaptInterval  badoption.Duration `json:"adapt_interval,omitempty"`
	HARQ           *bool              `json:"harq,omitempty"`
}

type TsubasaClientOptions struct {
	ServerOptions
	Servers          badoption.Listable[string] `json:"servers,omitempty"`
	Password         string                     `json:"password"`
	Transport        string                     `json:"transport,omitempty"`
	Obfs             bool                       `json:"obfs,omitempty"`
	ObfsPrefix       string                     `json:"obfs_prefix,omitempty"`
	Look             string                     `json:"look,omitempty"`
	LookName         string                     `json:"look_name,omitempty"`
	Also             badoption.Listable[string] `json:"also,omitempty"`
	Via              badoption.Listable[string] `json:"via,omitempty"`
	ViaPassword      string                     `json:"via_password,omitempty"`
	MTU              int                        `json:"mtu,omitempty"`
	Window           string                     `json:"window,omitempty"`
	Policy           string                     `json:"policy,omitempty"`
	Calibrate        *bool                      `json:"calibrate,omitempty"`
	PMTU             *bool                      `json:"pmtu,omitempty"`
	FEC              *TsubasaFECOptions         `json:"fec,omitempty"`
	CC               bool                       `json:"cc,omitempty"`
	Paths            int                        `json:"paths,omitempty"`
	Reorder          *bool                      `json:"reorder,omitempty"`
	ReorderHold      badoption.Duration         `json:"reorder_hold,omitempty"`
	ReorderDepth     int                        `json:"reorder_depth,omitempty"`
	Keepalive        badoption.Duration         `json:"keepalive,omitempty"`
	Hop              string                     `json:"hop,omitempty"`
	Rests            *bool                      `json:"rests,omitempty"`
	NoTailRepair     bool                       `json:"no_tail_repair,omitempty"`
	StreamWindow     uint64                     `json:"stream_window,omitempty"`
	ConnWindow       uint64                     `json:"conn_window,omitempty"`
	StreamSendBuffer int                        `json:"stream_send_buffer,omitempty"`
	Network          NetworkList                `json:"network,omitempty"`
	DialerOptions
}

type TsubasaOutboundOptions struct {
	TsubasaClientOptions
}

type TsubasaEndpointOptions struct {
	TsubasaClientOptions
	Address      badoption.Listable[netip.Prefix] `json:"address"`
	TunMTU       uint32                           `json:"tun_mtu,omitempty"`
	Streams      *bool                            `json:"streams,omitempty"`
	Datagrams    *bool                            `json:"datagrams,omitempty"`
	UDPTimeout   badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPMapping   UDPNATBehavior                   `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior                   `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                           `json:"udp_nat_max,omitempty"`
}
