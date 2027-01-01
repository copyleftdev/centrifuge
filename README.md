# centrifuge

Separates network packets into their layers, for [Blood](https://blood-lang.org). Spin blood in a
centrifuge and it settles into layers. This does the same to a frame.

```blood
let tube = centrifuge.Tube.new()                       // once, for all frames
centrifuge.spin(frame, wire, .Ethernet, mut tube)
if tube.find(.Ipv4) is .Some(l) {
    let p = centrifuge.Ipv4.of(l.of(frame))?
    let from = p.source()                              // a view into `frame`
}
tube.stop()                                            // why there are no more layers
```

- **No permissions.** The package can't open files or sockets. It only reads the bytes it is given.
- **No copies and no allocation.** Every field is a view into the frame, and a test fails if reading
  one allocates. Only names written as text go into memory, which the caller gives.
- **Exact about what is wrong.** A fault says where, and whether bytes are missing or a value can't be.
  A frame that the capture cut (`Cut`) isn't a broken one (`Bad`).

## What it reads

| | |
|---|---|
| Files | pcap in all variants, pcapng |
| Link | Ethernet, VLAN and QinQ, LLC and SNAP, Linux cooked v1 and v2, BSD loopback, ARP |
| Network | IPv4 with options, IPv6 with hop-by-hop, destination, routing, fragment and authentication headers, jumbo payloads |
| Transport | TCP with options, UDP, ICMP and ICMPv6 (the common header, and the packets they quote) |
| Application | DNS, mDNS and LLMNR: 27 record types, EDNS, DNSSEC, SVCB and HTTPS |
| Checksums | IP, TCP, UDP, ICMP, also those a network card was still to finish |

Not yet: putting fragments and TCP streams back together, MPLS, IGMP, SCTP, QUIC, GRE, VXLAN, Geneve,
TLS, HTTP, DHCP, NTP, and the bodies of most ICMP messages. DNS over TCP is only read if a segment
starts with a message and holds all of it.

## How it was checked

| | |
|---|---|
| Against Wireshark | `spec/compare.py` compares 120 fields with tshark 4.4.19, over the 831 test captures of the tcpdump project and 268 DNS messages from a public resolver. No unexplained difference. 9,453 frames are the same in every field. In 879 we stop earlier, at a protocol that isn't read here or at a broken header, and agree up to there. In 44 the two differ on purpose, and the script gives the reason. |
| Damaged input | 1.2 million damaged frames and as many damaged capture files: no trap, and no layer outside of the one around it. |
| The tests themselves | `spec/mistakes.py` plants 24 mistakes, one at a time. All are caught. |
| Speed | `examples/bench`, on 2,423 TCP and UDP frames from those captures (400 bytes on average), one core: 17 to 18 ns a frame, and about 45 ns with all checksums. The Rust crate etherparse 0.21.2 takes 19 ns for its layers. |

tshark can't read 14 of the files at all, so those weren't compared.

## Use from the command line

`examples/spin` prints every field of a capture file, under the names that Wireshark has for them.

MIT or Apache-2.0.
