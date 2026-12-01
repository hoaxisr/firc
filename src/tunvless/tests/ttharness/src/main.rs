use std::io::BufRead;
use trusttunnel_deeplink::{decode, encode, DeepLinkConfig};

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match mode {
            "D" => match decode(rest) {
                Ok(c) => println!("OK {}", serde_json::to_string(&c).unwrap()),
                Err(e) => println!("ERR {:?}", e),
            },
            "E" => {
                let c: DeepLinkConfig = serde_json::from_str(rest).unwrap();
                match encode(&c) {
                    Ok(l) => println!("OK {}", l),
                    Err(e) => println!("ERR {:?}", e),
                }
            }
            _ => println!("ERR mode"),
        }
    }
}
