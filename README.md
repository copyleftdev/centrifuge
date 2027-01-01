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

## Add it

```sh
blood pkg add github:copyleftdev/centrifuge@v0.1.0
```

It was made with Blood 0.0.28. Blood is young and its cryptography is unaudited, and so is this. Names
may still change before 1.0.

## How to read a header

Names mean the same everywhere:

- `X.of(bytes)` reads a header and checks that all of it is there. Then its fields can't fail.
- `size()` is how long the header is with its options, and `X_SIZE` how long it is at least.
- `kind()` or `protocol()` says what a header carries, and `follows()` which IP header or protocol
  comes next. `sum()` is the checksum as sent.
- `next()` goes through things whose sizes differ, and faults where one is wrong. Lists whose items
  all have the same size have `len()` and `at(i)`.
- `read()` says what an option or an extension means. What isn't known is `Other`, not a fault.

## Fragments and streams

`Rotor` does the layers, puts fragments together, and sorts TCP into streams:

```blood
let rotor = centrifuge.Rotor.new(.{}, .{}, key)        // 16 secret random bytes

let taken = rotor.add(frame, wire, .Ethernet, time)
let packet = rotor.packet(frame)                       // the whole packet, if this completed one
if rotor.tube.find(.Udp) is .Some(l) { let data = l.payload(packet) }
if taken.fed is .Turn(t) {
    let bytes = rotor.streams.ready(t.flow, t.side)    // in order, each byte once
    rotor.streams.consume(t.flow, t.side, bytes.len())
}
```

`examples/follow` is a whole program that does this. `Fragments` and `Streams` can be used on their
own too. They refuse a frame that is longer or shorter than the one that the layers are from.

- **Memory is fixed.** It is all taken at the start. By default that is 4 MiB for 64 packets in
  fragments, and 32 MiB for the unread bytes of 4,096 connections. When it is full, the oldest goes,
  and `evictions` counts it. A connection that was forgotten this way starts again in the middle.
- **Nothing is guessed.** Bytes that the receiver has and the capture doesn't are a `hole`, with its
  size. The stream waits there until you `skip` it. At the end of a capture, call `settle`.
- **Contradictions are reported.** Sending different bytes for the same place is a way to hide from an
  observer. A packet whose fragments do so is refused. In a stream the first bytes stay, and the
  `Turn` says `conflict`. Receivers differ in which bytes they keep, so don't trust either version.
- **Virtual networks don't mix.** Different ones often use the same addresses, so the number of the
  VXLAN, Geneve or NVGRE network is part of what tells connections and packets apart.
- **Forged packets do little.** Segments with a wrong checksum are refused. A reset has to be in the
  window, and a new start inside a running connection needs the answer of the other end.

## TLS and HTTP

They read one direction's bytes, as `streams.ready` has them, and say how many they used. A message
may be spread over any number of packets.

```blood
match centrifuge.speech(bytes) { .Tls => .., .Http => .., .Http2 => .., _ => .. }  // on any port

if tls[side].next(bytes)? is .Some(s) {                // one `Tls.new()` for each side
    if s.part is .Message(1) {
        let name = centrifuge.TlsClientHello.of(tls[side].message())?.server()?
    }
    streams.consume(flow, side, s.used)
}
if http.next(side, bytes, ended)? is .Some(s) {        // one `Http.new()` for both sides
    if s.part is .Head { from, to, .. } {
        let host = centrifuge.HttpHead.of(bytes[from..to])?.field("host")?
    }
    streams.consume(flow, side, s.used)
}
if http2.next(side, bytes)? is .Some(s) {              // one `Http2.new()` for both sides
    if s.part is .Head { stream, .. } {
        let path = http2.field(side, ":path")
    }
    streams.consume(flow, side, s.used)
}
```

`examples/talk` is a whole program that does this.

- **TLS is read up to where it is encrypted.** That is both hellos, and up to version 1.2 also the
  certificates. Nothing is decrypted. The second hellos after a retry are found too.
- **HTTP bodies end where they end.** Each message ends by its length, its chunks or the end of the
  connection, and answers to HEAD and CONNECT are matched with their requests. Bodies stay as they
  were sent: they aren't unpacked.
- **HTTP/2 is read from its start.** Its fields are packed with the help of earlier ones, so a
  connection that began before the capture, or has a hole, can't be read. One reader takes about
  800 KB by default, and a few bytes can't unpack into more than the limit.
- **Smuggling doesn't pass.** Servers that disagree on where a message ends can be made to see
  different requests. Lengths that differ, codings that hide the chunks, a space before a colon or a
  lone CR are faults. A message with a length and chunks goes on as RFC 9112 says, and is `unclear`.
  In HTTP/2, one that would be another message in HTTP/1 is `malformed`. Whether a body is as long as
  its `content-length` says isn't checked there.

## QUIC

The first packets of a QUIC connection are encrypted with keys that anybody can work out from the
packet itself. `Quic` does that, and finds the hellos of both sides in them.

```blood
let quic = centrifuge.Quic.new()                       // one for each pair of addresses and ports
let at: u64 = 0
while quic.next(side, datagram[at..])? is .Some(s) {   // side 0 or 1, for who sent it
    at += s.used
    if s.part is .Message(1) {
        let name = centrifuge.TlsClientHello.of(quic.message(side))?.server()?
    }
}
```

`examples/talk` does this too.

- **Only these first packets are opened.** Everything after both hellos has secret keys, and only
  the headers can be read. That includes HTTP/3.
- **A packet opens with the right keys or not at all.** Damaged ones come out as `Hidden`. Anybody
  who sees the first packet has these keys too, so a hello that opens isn't proof of who sent it.
- **Hellos may be in pieces.** They are put together in any order, over several packets. Different
  bytes for the same place are a `conflict`, and the first ones stay.
- **Detours are followed.** That is a retry by the server, which has to prove that it saw the
  client, a change of version, and a new connection with the same addresses.
- **It is found on any port** if its first packet is seen. After that, `spin` only knows it on 443.

## What it reads

| | |
|---|---|
| Files | pcap in all variants, pcapng |
| Link | Ethernet, VLAN and QinQ, LLC and SNAP, Linux cooked v1 and v2, BSD loopback, ARP |
| Network | IPv4 with options, IPv6 with hop-by-hop, destination, routing, fragment and authentication headers, jumbo payloads |
| Tunnels | MPLS, also in IP and UDP, GRE with all its options, NVGRE and the GRE of PPTP, VXLAN with group policy, Geneve with options, IP in IP |
| Groups | IGMP 1, 2 and 3, with sources and records |
| Transport | TCP with options, UDP, ICMP and ICMPv6 (the common header, and the packets they quote), SCTP with its chunks, parameters and causes, also in UDP |
| Application | DNS, mDNS and LLMNR: 27 record types, EDNS, DNSSEC, SVCB and HTTPS |
| Setting up | DHCP and BOOTP, also with options in the fields for names, relays and routes. DHCPv6 with options inside of options and through relays. NTP 3 and 4 with its fields, NTS and proofs, and its messages for managing a server |
| Secured | TLS records, alerts and handshake messages. Hellos with server name, ALPN, versions, groups, signatures and keys. Certificates as DER |
| QUIC | Versions 1 and 2: all headers, several packets in a datagram, tokens, retries and lists of versions. In the first packets: numbers, all frames, both hellos, and the client's parameters |
| Web | HTTP/2 without TLS: all frames, HPACK, bodies, trailers, pushes, padding and settings. HTTP/1.0 and 1.1: heads, fields, bodies by length, chunks or close, trailers, pipelines, and switches to another protocol |
| Put together | IPv4 and IPv6 fragments, TCP streams |
| Checksums | IP, TCP, UDP, SCTP, ICMP, IGMP, GRE, also those a network card was still to finish |

Not yet: HTTP/3 and anything else that needs secret keys, what is inside a certificate, PPP, ERSPAN,
NSH, the bodies of most ICMP messages, what rare DHCP options mean (they are given as bytes), the
lists in NTP's private messages, and putting SCTP messages back together that were sent in pieces.
What an MPLS label stands for isn't in the packet: IP is found by its version, and anything else,
like Ethernet over MPLS, is given as data. `spin` only reads DNS over TCP if a segment starts with a
message and holds all of it. QUIC's drafts before version 1 are only recognised.

## How it was checked

| | |
|---|---|
| Against Wireshark | `spec/compare.py` compares 302 fields with tshark 4.4.19, over the 831 test captures of the tcpdump project and 268 DNS messages from a public resolver. No unexplained difference. 9,524 frames are the same in every field. In 806 we stop earlier, at a protocol that isn't read here or at a broken header, and agree up to there. In 46 the two differ on purpose, and the script gives the reason. |
| Made-up packets | The public captures have few IGMP, SCTP, DHCP, DHCPv6 and NTP packets, so `spec/made_up.py`, which shares no code with the library, writes 5,000 of each. In two such sets, 2.2 million values agree with tshark. Two things differ on purpose: one IGMP field is the coded byte there and seconds here, and when both names of a DHCP message hold options, tshark reads them in the other order than RFC 2131 says. |
| Damaged input | 6 million damaged frames, half of them in tunnels, and as many damaged capture files: no trap, and no layer outside of the one around it. 600,000 frames were also given with the layers of another one, which never traps either. |
| Real connections | `spec/real_traffic.py` lets 48 streams and 40 large datagrams of the Linux kernel cross a link that loses 3% of packets, repeats 2% and reorders them. In 6 runs of 8 to 10 MB, every byte was the one that the receiving program got. With about 75 frames taken out of each capture, exactly the missing bytes were reported as holes. |
| Real TLS and HTTP | `spec/real_talk.py` records curl, OpenSSL and a pipelining client talking to nginx, once over a good link and once over one that loses 2% of packets. It covers TLS 1.2 and 1.3, a retry, refusals, client certificates, long certificate chains, HEAD, ranges, chunks both ways, compression, and HTTP/2 with parallel streams and long fields. In 45 recordings of each, 268,813 and 258,944 values are the same as in tshark, and 8,270 more on the bad link are in connections that tshark gave up on. On the good link it once missed an upload that was read here with the right checksum; why isn't known. Every whole file and every upload has the length and checksum of the original. Ranges and compressed bodies aren't compared, and tshark loses its way in the HTTP/1 pipeline, so there only the bodies are checked. |
| Made-up HTTP/2 | `spec/made_up_http2.py` does what those programs rarely do: padding, pushes, blocks cut anywhere, tables that change their size. In 2,000 connections, all 954,569 values are the same as in tshark. The 12 examples of the HPACK RFC come out right, and 80,000 connections are heard as they were said, however they are cut into pieces. 160,000 damaged ones don't trap. |
| Real QUIC | `spec/real_quic.py` records 24 HTTP/3 connections of curl and OpenSSL to nginx, once over a good link and once over one that loses 4% of packets and repeats 3%. Every server name comes out, also after retries and when a hello needs two packets. 10,803 values are the same as in tshark. 11 of the 48 connections aren't compared: there the server sent two retries, and tshark takes the second too, which clients ignore. In 311 short packets tshark shows no connection name, and we do, taking it to be as long as the one before. |
| Made-up QUIC | `spec/made_up_quic.py`, which has its own encryption, does what those programs rarely do: version 2, changes of version, hellos cut anywhere, out of order and repeated. In two sets of 2,000 connections, all 727,873 values are the same as in tshark. The examples of RFC 9001 and RFC 9369 open right. 80,000 more hellos are heard as they were said, and as many damaged ones don't trap. |
| Made-up TLS and HTTP | 80,000 HTTP connections and 60,000 TLS handshakes are heard as they were said, however they are cut into pieces. 700,000 damaged ones don't trap, and the cut changes nothing there either. |
| Made-up connections | 1,000 seeds of a simulated network for streams and for fragments each, with loss, repeats, other segment boundaries, and sequence numbers that pass zero. |
| The tests themselves | `spec/mistakes.py` plants 318 mistakes, one at a time. All are caught. |
| Speed | `examples/bench`, on 2,423 TCP and UDP frames from those captures (400 bytes on average), one core: 18 ns a frame, 52 ns with all checksums, and 78 ns with TCP streams put together too. The Rust crate etherparse 0.21.2 takes 18 to 19 ns for its layers. |

tshark can't read 14 of the files at all, so those weren't compared.

To run it again: `blood test` runs the tests, and `blood test --seeds 1000` more of the random ones.
The scripts in `spec/` need Python 3, and all that ask tshark or record traffic need Docker.
`spec/Dockerfile` has the images, and each script says at its top how to start it. The captures are in
`tests/` of [tcpdump](https://github.com/the-tcpdump-group/tcpdump) at commit `e78fd37cfe9d`. The DNS
messages and the 2,423 frames for the speed aren't included.

## Use from the command line

`examples/spin` prints every field of a capture file, under the names that Wireshark has for them.
`examples/follow` prints what its TCP connections and fragmented packets carried.
`examples/talk` prints the TLS handshakes and HTTP messages in them.

## Licence

MIT or Apache-2.0, at your choice.
