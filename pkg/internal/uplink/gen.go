// Package uplink connects private interfaces to an existing Linux IPv4 uplink.
package uplink

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel relay ../../../bpf/uplink.c -- -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu
