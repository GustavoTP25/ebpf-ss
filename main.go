package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" -type event recvmsgss recvmsg_ss.bpf.c -- -I.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	afInet  = 2  // AF_INET
	afInet6 = 10 // AF_INET6
)

var tcpStates = map[uint8]string{
	1: "ESTAB", 2: "SYN-SENT", 3: "SYN-RECV", 4: "FIN-WAIT-1",
	5: "FIN-WAIT-2", 6: "TIME-WAIT", 7: "CLOSE", 8: "CLOSE-WAIT",
	9: "LAST-ACK", 10: "LISTEN", 11: "CLOSING",
}

func main() {
	if len(os.Args) != 2 {
		log.Fatalf("uso: %s <ip-para-filtrar>\nexemplo: %s 142.250.219.14", os.Args[0], os.Args[0])
	}

	ip := net.ParseIP(os.Args[1])
	if ip == nil {
		log.Fatalf("IP inválido: %q", os.Args[1])
	}

	var family uint32
	var addr [16]byte
	if v4 := ip.To4(); v4 != nil {
		family = afInet
		copy(addr[:4], v4) // os outros 12 bytes ficam zerados
	} else {
		family = afInet6
		copy(addr[:], ip.To16())
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remover memlock: %v", err)
	}

	var objs recvmsgssObjects
	if err := loadRecvmsgssObjects(&objs, nil); err != nil {
		log.Fatalf("carregar objetos eBPF: %v", err)
	}
	defer objs.Close()

	// Monta os bytes do struct ip_filter (C): __u32 family + __u8 addr[16].
	// Escrever como []byte evita depender do nome exato que o bpf2go
	// daria ao tipo Go gerado para ip_filter (não pedimos para gerá-lo
	// com -type, então usamos o layout bruto diretamente).
	filterBytes := make([]byte, 4+len(addr))
	binary.LittleEndian.PutUint32(filterBytes[0:4], family)
	copy(filterBytes[4:], addr[:])

	if err := objs.Target.Put(uint32(0), filterBytes); err != nil {
		log.Fatalf("configurar filtro de IP: %v", err)
	}

	lEnter, err := link.Tracepoint("syscalls", "sys_enter_recvmsg", objs.OnEnter, nil)
	if err != nil {
		log.Fatalf("attach enter: %v", err)
	}
	defer lEnter.Close()

	lExit, err := link.Tracepoint("syscalls", "sys_exit_recvmsg", objs.OnExit, nil)
	if err != nil {
		log.Fatalf("attach exit: %v", err)
	}
	defer lExit.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		rd.Close()
	}()

	log.Printf("Vigiando conexões com %s ... (rode `ss -t` ou `ss -u` em outro terminal)", ip)

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("ringbuf read: %v", err)
			continue
		}

		var ev recvmsgssEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			log.Printf("decode evento: %v", err)
			continue
		}

		printEvent(&ev)
	}
}

func printEvent(ev *recvmsgssEvent) {
	var srcIP, dstIP net.IP
	switch ev.Family {
	case afInet:
		srcIP, dstIP = net.IP(ev.Src[:4]), net.IP(ev.Dst[:4])
	case afInet6:
		srcIP, dstIP = net.IP(ev.Src[:]), net.IP(ev.Dst[:])
	default:
		fmt.Printf("pid=%d família desconhecida (%d)\n", ev.Pid, ev.Family)
		return
	}

	st, ok := tcpStates[ev.State]
	if !ok {
		st = fmt.Sprintf("%d", ev.State)
	}

	fmt.Printf("pid=%d  %-10s  %s:%d -> %s:%d\n",
		ev.Pid, st, srcIP, ev.Sport, dstIP, ev.Dport)
}