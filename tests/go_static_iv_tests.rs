use nyx_scanner::{scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn only_constant_initialization_vectors_report_on_encryption() {
    let source = r#"package secrets
import (
    "crypto/aes"
    c "crypto/cipher"
    "crypto/rand"
)
func configure(block c.Block) {
    fixed := make([]byte, aes.BlockSize)
    c.NewCBCEncrypter(block, fixed) // report
    c.NewCFBEncrypter(block, []byte("abcdefghijklmnop")) // report
    c.NewCBCEncrypter(block, []byte{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}) // report
    fresh := make([]byte, aes.BlockSize)
    rand.Read(fresh)
    c.NewCBCEncrypter(block, fresh)
    alias := make([]byte, 16)
    rand.Read(alias[:])
    c.NewCFBEncrypter(block, alias)
    c.NewCBCDecrypter(block, []byte("abcdefghijklmnop"))
}
type custom struct{}
func (custom) NewCBCEncrypter(block c.Block, iv []byte) {}
func ordinary(c custom, block c.Block) { c.NewCBCEncrypter(block, []byte("abcdefghijklmnop")) }
"#;
    assert_reports(source);
}

#[test]
fn fixed_iv_tracks_the_local_value_and_block_size() {
    assert_reports(
        r#"package controls
import (
    c "crypto/cipher"
    "crypto/aes"
    "crypto/des"
    "crypto/rand"
)
type local struct {}
func (local) NewCBCEncrypter(b c.Block, value []byte) {}
func fresh() []byte { data := make([]byte, 16); rand.Read(data); return data }
func repeated(block c.Block) {
    iv := make([]byte, 16)
    c.NewCBCEncrypter(block, iv) // report
    c.NewCFBEncrypter(block, iv)
}
func paired(block c.Block) {
    a, /* pad */ iv, b, d := 1, fresh(), make([]byte, 16), /* pad */ 2
    _, _, _ = a, b, d
    c.NewCFBEncrypter(block, iv)
}
func syntax(block c.Block) {
    c.NewCFBEncrypter(block, (make([]byte, block.BlockSize()))) // report
    (c.NewCBCEncrypter)(block, ([]byte("abcdefghabcdefgh"))) // report
    c.NewCFBEncrypter(block, make([]byte, 0))
    c.NewCBCEncrypter(block, []byte{/* empty */})
}
func labeled(block c.Block) {
    goto bind
bind:
    c := local{}
    c.NewCBCEncrypter(block, []byte("abcdefghabcdefgh"))
}
func size(key []byte) {
    block, _ := aes.NewCipher(key)
    c.NewCBCEncrypter(block, []byte("short"))
    c.NewCBCEncrypter(block, make([]byte,8))
    c.NewCBCEncrypter(block, make([]byte, 4+4))
    const short = 8
    c.NewCBCEncrypter(block, make([]byte, short))
    other, _ := des.NewCipher(key)
    c.NewCBCEncrypter(block, make([]byte, other.BlockSize()))
    c.NewCBCEncrypter(other, make([]byte, other.BlockSize())) // report
    c.NewCBCEncrypter(block, []byte("abcdefghabcdefgh")) // report
}
func mutation(block c.Block) {
    iv := make([]byte, 16)
    write := func(){rand.Read(iv)}
    write()
    c.NewCBCEncrypter(block, iv)
}

func ordinary(key []byte) {
    block, _ := aes.NewCipher(key)
    iv := make([]byte, block.BlockSize())
    c.NewCBCEncrypter(block, iv) // report
    c.NewCFBEncrypter(block, (iv)) // report
}
func validUntilUse(block c.Block) {
    iv := make([]byte, 16)
    c.NewCFBEncrypter(block, iv) // report
    rand.Read(iv)
    c.NewCFBEncrypter(block, iv)
}
func reentry(block c.Block, repeat bool) {
    iv := make([]byte, 16)
    for repeat {
        c.NewCBCEncrypter(block, iv)
        rand.Read(iv)
    }
}
func narrow(key []byte) {
    block, _ := des.NewTripleDESCipher(key)
    c.NewCBCEncrypter(block, []byte("\xff1234567")) // report
    c.NewCFBEncrypter(block, []byte("\u00e9123456")) // report
    c.NewCFBEncrypter(block, []byte("\xff12345678"))
    c.NewCBCEncrypter(block, make([]byte, 0x10))
    c.NewCBCEncrypter(block, make([]byte, 0o10)) // report
}
func rebound(key []byte, other c.Block) {
    block, _ := aes.NewCipher(key)
    block = other
    c.NewCBCEncrypter(block, make([]byte, 8)) // report
}
"#,
    );
}

#[test]
fn fixed_iv_keeps_findings_in_large_functions() {
    let mut source = String::from(
        "package storage\nimport c \"crypto/cipher\"\nfunc configure(block c.Block) {\n",
    );
    for i in 0..180 {
        source.push_str(&format!(
            "v{i} := make([]byte, 16)\nc.NewCFBEncrypter(block, v{i}) // report\n"
        ));
    }
    source.push_str("}\n");
    assert_reports(&source);
}

fn assert_reports(source: &str) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("configure.go"), source).unwrap();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("// report"))
        .map(|(i, _)| i + 1)
        .collect();
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let found: BTreeSet<_> = scan_no_index(dir.path(), &cfg)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "go.crypto.static_iv")
        .map(|d| d.line)
        .collect();
    assert_eq!(found, expected);
}
