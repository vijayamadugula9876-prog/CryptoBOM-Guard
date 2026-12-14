// tls-capture passively records packets matching a BPF filter to a pcap file.
// It does not initiate a connection or alter the target.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	device := flag.String("interface", "", "capture interface name (required; list interfaces with -list)")
	filter := flag.String("filter", "tcp port 443", "libpcap/BPF filter")
	duration := flag.Duration("duration", 15*time.Second, "capture duration, for example 20s")
	output := flag.String("output", "../out/tls-handshake.pcap", "pcap output path")
	list := flag.Bool("list", false, "list capture interfaces and exit")
	flag.Parse()

	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatalf("list capture interfaces: %v", err)
	}
	if *list {
		for _, d := range devices {
			fmt.Printf("%s\t%s\n", d.Name, d.Description)
		}
		return
	}
	if *device == "" {
		log.Fatal("-interface is required; run with -list to see available interfaces")
	}
	if *duration <= 0 {
		log.Fatal("-duration must be positive")
	}

	handle, err := pcap.OpenLive(*device, 65535, true, 250*time.Millisecond)
	if err != nil {
		log.Fatalf("open interface %q (packet capture permissions/Npcap may be required): %v", *device, err)
	}
	defer handle.Close()
	if err := handle.SetBPFFilter(*filter); err != nil {
		log.Fatalf("apply BPF filter %q: %v", *filter, err)
	}

	if err := os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		log.Fatalf("create output directory: %v", err)
	}
	file, err := os.Create(*output)
	if err != nil {
		log.Fatalf("create pcap %q: %v", *output, err)
	}
	defer file.Close()

	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, handle.LinkType()); err != nil {
		log.Fatalf("write pcap header: %v", err)
	}

	log.Printf("capturing on %s with filter %q for %s; writing %s", *device, *filter, *duration, *output)
	deadline := time.Now().Add(*duration)
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetSource.DecodeOptions = gopacket.DecodeOptions{Lazy: true, NoCopy: true}
	var saved int
	for time.Now().Before(deadline) {
		packet, readErr := packetSource.NextPacket()
		if readErr != nil {
			if readErr == pcap.NextErrorTimeoutExpired {
				continue
			}
			log.Fatalf("read packet: %v", readErr)
		}
		ci := packet.Metadata().CaptureInfo
		data := packet.Data()
		if err := writer.WritePacket(ci, data); err != nil {
			log.Fatalf("write packet: %v", err)
		}
		saved++
	}
	if err := writer.Flush(); err != nil {
		log.Fatalf("flush pcap: %v", err)
	}
	if err := file.Sync(); err != nil {
		log.Fatalf("sync pcap: %v", err)
	}
	if saved == 0 {
		log.Printf("no packets matched the filter; check the interface, filter, and capture permissions")
		return
	}
	log.Printf("saved %d packets to %s", saved, *output)
}
