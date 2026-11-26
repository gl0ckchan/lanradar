use std::collections::HashMap;
use std::env;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, UdpSocket, SocketAddr};
use std::time::{Instant, Duration};
use std::thread;

use pnet::datalink::{self, NetworkInterface, Config, DataLinkSender};
use pnet::datalink::Channel::Ethernet;
use pnet::packet::{Packet, MutablePacket};
use pnet::packet::ethernet::{EtherTypes, MutableEthernetPacket, EthernetPacket};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, MutableArpPacket, ArpPacket};
use pnet::packet::dns::{DnsPacket, DnsTypes, MutableDnsPacket, Opcode};
use pnet::util::MacAddr;

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.len() < 2 {
        let program_name = &args[0];
        eprintln!("USAGE: {} <interface>", program_name);
        return;
    }

    let interface_name = &args[1];
    let interface_names_match = |iface: &NetworkInterface| iface.name == *interface_name;

    let interfaces = datalink::interfaces();
    let interface = interfaces.into_iter().find(interface_names_match).expect("cannot find the passed interface");

    let config = Config { read_timeout: Some(Duration::from_millis(500)), ..Default::default() };
    let (mut tx, mut rx) = match datalink::channel(&interface, config) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => panic!("unhandled channel type"),
        Err(err) => panic!("An error occurred when creating the datalink channel: {err}")
    };

    let source_mac = interface.mac.unwrap_or_else(|| {
        println!("Interface has no MAC address");
        MacAddr::new(0, 0, 0, 0, 0, 0)
    });

    let source_ip = interface
        .ips
        .iter()
        .find_map(|ip_net| {
            if let IpAddr::V4(ipv4) = ip_net.ip() {
                Some(ipv4)
            } else {
                None
            }
        })
        .unwrap_or_else(|| Ipv4Addr::new(192, 168, 0, 100));

    println!("interface_name\t=\t{}", interface.name);
    println!("source_mac\t=\t{source_mac}");
    println!("source_ip\t=\t{source_ip}");

    let network_octets = source_ip.octets();

    const RATE_LIMIT_MS: u64 = 25;

    let thread_send = thread::spawn(move || {
        for host in 1..=254u8 {
            // @Incomplete @Hack
            // During the experiments, it turned out that access points and routers may have a rate limit on broadcast requests.
            // To bypass this, we sleep for 25 milliseconds. And even that doesn’t always help.
            // In some runs, we get all the clients; in others, only the access point.
            // We need to figure this out a bit later.

            let ip = Ipv4Addr::new(network_octets[0], network_octets[1], network_octets[2], host);
            println!("sending to {ip}...");
            send_arp(&mut tx, &ip, &source_ip, &source_mac);
            std::thread::sleep(Duration::from_millis(RATE_LIMIT_MS));
        }
    });

    // @Hack
    // The gateway does not necessarily have to be located at .1. It is better to obtain it from the OS routing table.
    let router_ip = Ipv4Addr::new(network_octets[0], network_octets[1], network_octets[2], 1);

    // @Incomplete
    // If responses from devices arrive too quickly, we will lose them, because
    // packet processing occurs ONLY after sending requests to all 254 devices.
    // In the future, we will need to run the response reading in a separate thread.
    let thread_receive = thread::spawn(move || {
        let mut alive_hosts = Vec::new();
        alive_hosts.push(router_ip);

        let deadline = Instant::now() + Duration::from_secs(5);

        while Instant::now() < deadline {
            match rx.next() {
                Ok(packet) => {
                    let Some(ethernet_packet) = EthernetPacket::new(packet) else { continue; };
                    if ethernet_packet.get_ethertype() != EtherTypes::Arp { continue; }

                    let Some(arp_packet) = ArpPacket::new(ethernet_packet.payload()) else { continue; };
                    if arp_packet.get_target_proto_addr() != source_ip { continue; }

                    let client_ip = arp_packet.get_sender_proto_addr();
                    let client_mac = arp_packet.get_sender_hw_addr();
                    println!("sender\t=\t{}\t: {}", client_ip, client_mac);

                    alive_hosts.push(client_ip);
                }

                Err(err) if err.kind() == ErrorKind::TimedOut => continue,
                Err(err) => {
                    eprintln!("ERROR: cannot read packet: {err}");
                    break;
                }
            }
        }

        alive_hosts
    });

    thread_send.join().unwrap();
    let alive_hosts = thread_receive.join().unwrap();

    let mut clients_and_hostnames: HashMap<Ipv4Addr, String> = HashMap::new();
    for client_ip in alive_hosts {
        let hostname = match get_client_hostname(&client_ip, &router_ip) {
            Ok(hostname) => hostname,
            Err(err) => {
                eprintln!("ERROR: cannot get hostname for client {client_ip}: {err}");
                continue;
            }
        };
        clients_and_hostnames.insert(client_ip, hostname);
    }

    for (client, hostname) in &clients_and_hostnames {
        println!("{client}:\t{hostname}");
    }
}

fn send_arp(tx: &mut Box<dyn DataLinkSender>, target_ip: &Ipv4Addr, source_ip: &Ipv4Addr, source_mac: &MacAddr) {
    // We manually construct all the headers, unlike get_client_hostname.
    // It is impossible to translate the entire operation scheme into std::net,
    // since ARP operates at the 2nd OSI layer, while UDP operates at the 4th.

    const MIN_ETH_FRAME_SIZE: usize = 60;

    let ethernet_size = EthernetPacket::minimum_packet_size();
    let arp_size = MutableArpPacket::minimum_packet_size();
    let used_packet_size = ethernet_size + arp_size;
    let total_packet_size = used_packet_size.max(MIN_ETH_FRAME_SIZE);

    tx.build_and_send(1, total_packet_size, &mut |packet| {
         for b in &mut packet[used_packet_size..] {
            *b = 0;
        }

        let Some(mut ethernet_packet) = MutableEthernetPacket::new(packet) else { return; };

        ethernet_packet.set_destination(MacAddr::broadcast());
        ethernet_packet.set_source(*source_mac);
        ethernet_packet.set_ethertype(EtherTypes::Arp);

        let Some(mut arp_packet) = MutableArpPacket::new(ethernet_packet.payload_mut()) else { return; };
        arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp_packet.set_protocol_type(EtherTypes::Ipv4);
        arp_packet.set_hw_addr_len(6);
        arp_packet.set_proto_addr_len(4);
        arp_packet.set_operation(ArpOperations::Request);
        arp_packet.set_sender_hw_addr(*source_mac);
        arp_packet.set_sender_proto_addr(*source_ip);
        arp_packet.set_target_hw_addr(MacAddr::new(0, 0, 0, 0, 0, 0));
        arp_packet.set_target_proto_addr(*target_ip);
    });
}

fn get_client_hostname(client_ip: &Ipv4Addr, router_ip: &Ipv4Addr) -> Result<String, Box<dyn std::error::Error>> {
    let ptr_domain = ipv4_to_ptr_domain(*client_ip);
    let qname = encode_qname(&ptr_domain);

    let total_len = 12 + qname.len() + 4;
    let mut buffer = vec![0u8; total_len];

    let mut dns_header = MutableDnsPacket::new(&mut buffer[..12]).ok_or("cannot create MutableDnsPacket")?;
    dns_header.set_id(0x1337);
    dns_header.set_is_response(0);
    dns_header.set_opcode(Opcode::StandardQuery);
    dns_header.set_is_recursion_desirable(1);
    dns_header.set_query_count(1);

    let mut offset = 12;
    buffer[offset..offset + qname.len()].copy_from_slice(&qname);
    offset += qname.len();

    buffer[offset..offset + 2].copy_from_slice(&DnsTypes::PTR.0.to_be_bytes());
    buffer[offset + 2..offset + 4].copy_from_slice(&1u16.to_be_bytes());

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;

    let router_ip_with_port = SocketAddr::new(IpAddr::V4(*router_ip), 53);
    socket.send_to(&buffer, router_ip_with_port)?;

    let mut recv_buf = [0u8; 512];
    let (amt, _) = socket.recv_from(&mut recv_buf)?;
    let packet_bytes = &recv_buf[..amt];

    if let Some(response) = DnsPacket::new(packet_bytes) {
        let mut pos = 12 + qname.len() + 4;

        for _ in 0..response.get_response_count() {
            if pos >= packet_bytes.len() {
                break;
            }

            if (packet_bytes[pos] & 0xC0) == 0xC0 {
                pos += 2;
            } else {
                while pos < packet_bytes.len() && packet_bytes[pos] != 0 {
                    pos += 1 + (packet_bytes[pos] as usize);
                }
                pos += 1;
            }

            if pos + 10 > packet_bytes.len() {
                break;
            }
            let rtype = u16::from_be_bytes([packet_bytes[pos], packet_bytes[pos + 1]]);
            let rdlength = u16::from_be_bytes([packet_bytes[pos + 8], packet_bytes[pos + 9]]) as usize;
            pos += 10;

            if rtype == DnsTypes::PTR.0 {
                let hostname = decode_dns_name(packet_bytes, pos);
                return Ok(hostname);
            }

            pos += rdlength;
        }
    }

    Ok(String::new())
}

fn ipv4_to_ptr_domain(ip: Ipv4Addr) -> String {
    let octets = ip.octets();
    format!(
        "{}.{}.{}.{}.in-addr.arpa",
        octets[3], octets[2], octets[1], octets[0]
    )
}

fn encode_qname(domain: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in domain.split('.') {
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

fn decode_dns_name(full_packet: &[u8], mut offset: usize) -> String {
    let mut labels = Vec::new();
    let mut jumps = 0;

    while offset < full_packet.len() {
        let len = full_packet[offset];

        if len == 0 {
            break;
        }

        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= full_packet.len() {
                break;
            }
            let ptr = (((len as usize) & 0x3F) << 8) | (full_packet[offset + 1] as usize);
            offset = ptr;
            jumps += 1;
            if jumps > 10 {
                break;
            }
            continue;
        }

        offset += 1;
        let end = offset + (len as usize);
        if end > full_packet.len() {
            break;
        }
        if let Ok(label) = std::str::from_utf8(&full_packet[offset..end]) {
            labels.push(label.to_string());
        }
        offset = end;
    }

    labels.join(".")
}
