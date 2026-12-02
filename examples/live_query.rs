//! Ask a real DNS server one question and print what the crate makes of the reply.
//!
//! ```text
//! cargo run --example live_query -- SERVER NAME [TYPE] [--save FILE]
//! ```
//!
//! `SERVER` is an address, with an optional port (`1.1.1.1`, `9.9.9.9:53`, `[2606:4700:4700::1111]`).
//! `TYPE` is `A` (the default), `AAAA`, `CNAME`, or a number. The example builds the query with
//! `Query::request`, sends it in one UDP datagram from the standard library, and gives the reply to
//! `Query::accept`. When the server sets the truncated flag, `accept` says
//! `ReplyError::Truncated`, and the example asks again over TCP with `Query::request_tcp` and
//! `TcpReply`, as the documentation of that error directs. It prints each record, or the error.
//! `--save FILE` keeps the raw reply bytes, the way `tests/fixtures` holds them.
//!
//! The standard library only: no dependency, and no policy beyond a five second timeout.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain_name_stub_resolver::{
    MAXIMUM_TCP_MESSAGE_BYTES, MAXIMUM_UDP_MESSAGE_BYTES, PORT, Query, RecordType, ReplyError,
    TcpReply, canonical_name_target,
};

const TIMEOUT: Duration = Duration::from_secs(5);

fn record_type(text: &str) -> Result<RecordType, String> {
    match text.to_ascii_uppercase().as_str() {
        "A" => Ok(RecordType::IPV4_ADDRESS),
        "AAAA" => Ok(RecordType::IPV6_ADDRESS),
        "CNAME" => Ok(RecordType::CANONICAL_NAME),
        "TXT" => Ok(RecordType::from(16)),
        "MX" => Ok(RecordType::from(15)),
        "NS" => Ok(RecordType::from(2)),
        other => other
            .parse::<u16>()
            .map(RecordType::from)
            .map_err(|_| format!("unknown record type {text:?}")),
    }
}

fn server_socket(text: &str) -> Result<SocketAddr, String> {
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return Ok(socket);
    }
    text.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, PORT))
        .map_err(|_| format!("server {text:?} is not an address"))
}

/// An id that is not a constant: the clock's nanoseconds, mixed. A real resolver draws from an
/// entropy source; this example only needs a different id on each run.
fn transaction_id() -> u16 {
    let nanoseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mixed = nanoseconds.wrapping_mul(0x9e37_79b9) ^ std::process::id();
    (mixed >> 8) as u16
}

fn over_udp(server: SocketAddr, query: &Query) -> std::io::Result<Vec<u8>> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.connect(server)?;
    let mut out = [0u8; MAXIMUM_UDP_MESSAGE_BYTES];
    let n = query.request(&mut out).map_err(std::io::Error::other)?;
    socket.send(&out[..n])?;
    let mut reply = vec![0u8; 4096];
    let got = socket.recv(&mut reply)?;
    reply.truncate(got);
    Ok(reply)
}

fn over_tcp(server: SocketAddr, query: &Query) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let mut out = [0u8; MAXIMUM_UDP_MESSAGE_BYTES + 2];
    let n = query.request_tcp(&mut out).map_err(std::io::Error::other)?;
    stream.write_all(&out[..n])?;
    let mut buffer = vec![0u8; MAXIMUM_TCP_MESSAGE_BYTES + 2];
    let mut reply = TcpReply::new(&mut buffer);
    let mut chunk = [0u8; 2048];
    loop {
        let got = stream.read(&mut chunk)?;
        if got == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if reply.feed(&chunk[..got]).map_err(std::io::Error::other)? {
            return Ok(reply.message().unwrap_or_default().to_vec());
        }
    }
}

/// Judge `reply` against `query` and print each record, or the refusal. True when it was an answer.
fn report(query: &Query, reply: &[u8]) -> Result<bool, ReplyError> {
    let answer = query.accept(reply)?;
    println!(
        "answer: {} bytes, owner {}, ttl {} seconds, {} record(s)",
        reply.len(),
        answer.canonical(),
        answer.ttl_seconds(),
        answer.records().len()
    );
    for record in answer.records() {
        let shown = if let Some(ip) = record.ipv4_address() {
            ip.to_string()
        } else if let Some(ip) = record.ipv6_address() {
            ip.to_string()
        } else if record.record_type == RecordType::CANONICAL_NAME {
            canonical_name_target(reply, &record)
                .map_or_else(|e| format!("bad name: {e}"), |name| name.to_string())
        } else {
            format!("{} data bytes: {:02x?}", record.data.len(), record.data)
        };
        println!(
            "  {} {:?} ttl {} {shown}",
            record.name, record.record_type, record.ttl_seconds
        );
    }
    Ok(true)
}

fn run() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let save = args.iter().position(|a| a == "--save").map(|at| {
        let file = args.get(at + 1).cloned();
        args.drain(at..args.len().min(at + 2));
        file
    });
    let (server, name, kind) = match args.as_slice() {
        [server, name] => (server, name, "A"),
        [server, name, kind] => (server, name, kind.as_str()),
        _ => return Err("usage: live_query SERVER NAME [TYPE] [--save FILE]".into()),
    };
    let server = server_socket(server)?;
    let kind = record_type(kind)?;
    let name = domain_name_stub_resolver::Name::from_dotted(name)
        .map_err(|e| format!("name {name:?}: {e}"))?;
    let query = Query::with_record_type(transaction_id(), name, kind)
        .map_err(|e| format!("record type {kind:?}: {e}"))?;

    println!(
        "query: {} {kind:?} id {:#06x} to {server} over UDP",
        query.name(),
        query.id()
    );
    let mut reply = over_udp(server, &query).map_err(|e| format!("udp: {e}"))?;
    let mut verdict = report(&query, &reply);
    if verdict == Err(ReplyError::Truncated) {
        println!(
            "refused: {} (the truncated flag is set); asking again over TCP",
            ReplyError::Truncated
        );
        reply = over_tcp(server, &query).map_err(|e| format!("tcp: {e}"))?;
        verdict = report(&query, &reply);
    }
    if let Some(Some(file)) = save {
        std::fs::write(&file, &reply).map_err(|e| format!("{file}: {e}"))?;
        println!("saved {} bytes to {file}", reply.len());
    }
    match verdict {
        Ok(_) => Ok(()),
        Err(error) => {
            println!("refused: {error} ({error:?})");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
