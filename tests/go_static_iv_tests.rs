use nyx_scanner::{scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn only_constant_initialization_vectors_report_on_encryption() {
    let dir = tempfile::tempdir().unwrap();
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
    fs::write(dir.path().join("configure.go"), source).unwrap();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("// report"))
        .map(|(i, _)| i + 1)
        .collect();
    let found: BTreeSet<_> = scan_no_index(dir.path(), &Config::default())
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "go.crypto.static_iv")
        .map(|d| d.line)
        .collect();
    assert_eq!(found, expected);
}
