//go:build !linux

package tunnel

import "net"

func tcpStats(*net.TCPConn, string, string, string) func() { return func() {} }
