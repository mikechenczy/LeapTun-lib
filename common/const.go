package common

import (
	"encoding/json"
)

var (
	Server = ""
)

const (
	Version         = "v1.7"
	Website         = "https://tun.mjczy.top/"
	Source          = "https://github.com/mikechenczy/LeapTun"
	tunPacketOffset = 14
	maxLimit        = 1 << 23
	//maxLimit = 2147483647
)

type Message struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}
