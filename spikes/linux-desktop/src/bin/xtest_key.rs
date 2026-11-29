use x11rb::connection::Connection;
use x11rb::protocol::xproto::ConnectionExt;
use x11rb::protocol::xtest::ConnectionExt as XTest;
use x11rb::wrapper::ConnectionExt as _;

const KEYSYMS: [u32; 3] = [0xffe3, 0xffe9, 0x0061];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (conn, screen) = x11rb::connect(None)?;
    let root = conn.setup().roots[screen].root;
    let min = conn.setup().min_keycode;
    let max = conn.setup().max_keycode;
    let map = conn.get_keyboard_mapping(min, max - min + 1)?.reply()?;
    let per = map.keysyms_per_keycode as usize;
    let codes: Vec<u8> = KEYSYMS
        .iter()
        .map(|sym| {
            map.keysyms
                .chunks(per)
                .position(|c| c.contains(sym))
                .map(|i| min + i as u8)
                .ok_or("keysym not mapped")
        })
        .collect::<Result<_, _>>()?;
    for &code in &codes {
        conn.xtest_fake_input(2, code, 0, root, 0, 0, 0)?;
    }
    for &code in codes.iter().rev() {
        conn.xtest_fake_input(3, code, 0, root, 0, 0, 0)?;
    }
    conn.sync()?;
    println!("xtest sent ctrl+alt+a keycodes={codes:?}");
    Ok(())
}
