//! Replays the fixed-key Noise XX transcript through `snow` (the library ffsp-protocol uses)
//! and prints the same keys as noise_vectors.txt, so the Swift/Python vectors are snow's.
fn main() {
    let params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let mut i = snow::Builder::new(params.clone()).local_private_key(&[1; 32]).unwrap()
        .fixed_ephemeral_key_for_testing_only(&[2; 32]).build_initiator().unwrap();
    let mut r = snow::Builder::new(params).local_private_key(&[3; 32]).unwrap()
        .fixed_ephemeral_key_for_testing_only(&[4; 32]).build_responder().unwrap();
    let (mut buf, mut out) = ([0u8; 256], [0u8; 256]);
    let mut msgs = vec![];
    for step in 0..3 {
        let (w, rd) = if step % 2 == 0 { (&mut i, &mut r) } else { (&mut r, &mut i) };
        let n = w.write_message(&[], &mut buf).unwrap();
        rd.read_message(&buf[..n], &mut out).unwrap();
        msgs.push(hex::encode(&buf[..n]));
    }
    for (k, m) in msgs.iter().enumerate() { println!("noise.msg{}={}", k + 1, m); }
    println!("noise.h={}", hex::encode(i.get_handshake_hash()));
    let (k1, k2) = i.dangerously_get_raw_split();
    println!("noise.k1={}\nnoise.k2={}", hex::encode(k1), hex::encode(k2));
}
