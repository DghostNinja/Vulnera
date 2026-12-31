package server

import (
	"net"
	"testing"
)

func TestLocalAIReachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if !localAIReachable("http://" + addr) {
		t.Fatalf("listening local address %s was not detected", addr)
	}
	_ = ln.Close()
	if localAIReachable("http://" + addr) {
		t.Fatalf("closed address %s still reported reachable", addr)
	}
	if localAIReachable("") || localAIReachable("not a url") {
		t.Fatal("invalid URLs reported reachable")
	}
}
