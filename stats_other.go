//go:build !linux

package main

import "net"

func tcpStats(*net.TCPConn, string, string, string) func() { return func() {} }
