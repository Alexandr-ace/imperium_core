fn main() {
    let client: Client = Client;
    let messages = client.send("Привет");
    let server: Server = Server;
    // messages[0] ^= 0xFF;
    server.receive(&messages);
}

struct Client;

impl Client {
    fn send(&self, message: &str) -> Vec<u8> {
        let bytes: Vec<u8> = message.as_bytes().to_vec();
        bytes
    }
}

struct Server;

impl Server {
    fn receive(&self, packet: &[u8]) {
        match std::str::from_utf8(packet) {
            Ok(text) => println!("Получено: {text}"),
            Err(err) => println!("Битый UTF-8: {err}"),
        }
    }
}

// cargo run --bin primarch_01
