use nyx_scanner::patterns::Severity;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use std::{collections::BTreeSet, fs, path::Path};

#[test]
fn triple_des_reports_at_low_severity_on_resolved_cipher_factories() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let java = r#"import javax.crypto.Cipher;
import java.security.MessageDigest;
import java.util.Properties;
class Algorithm {
    static void configure() throws Exception {
        Cipher.getInstance("DESede"); // low
        javax.crypto.Cipher.getInstance("DeSeDe/CBC/PKCS5Padding", "SunJCE"); // low
        Cipher.getInstance("DES/CBC/PKCS5Padding"); // medium
        Cipher.getInstance("AES/GCM/NoPadding", "DESede");
        Cipher.getInstance("DESedeWrap");
        MessageDigest.getInstance("DESede");
        Local.getInstance("DESede");
    }
    Object configured() throws Exception {
        Properties cfg = new Properties();
        cfg.load(this.getClass().getClassLoader().getResourceAsStream("legacy.properties"));
        String name = cfg.getProperty("cipher");
        return Cipher.getInstance(name); // low
    }
    static class Local { static Object getInstance(String s) { return s; } }
}
"#;
    let go = r#"package cryptoexample
import d "crypto/des"
import "crypto/rc4"
type local struct{}
func (local) NewTripleDESCipher([]byte) {}
func configure(key []byte) {
    d.NewTripleDESCipher(key) // low
    d.NewCipher(key) // medium
    rc4.NewCipher(key) // medium
}
func localReceiver(d local, key []byte) {
    d.NewTripleDESCipher(key)
}
"#;
    fs::create_dir_all(root.join("src/main/java")).unwrap();
    fs::create_dir_all(root.join("src/main/resources")).unwrap();
    fs::write(root.join("src/main/java/Algorithm.java"), java).unwrap();
    fs::write(
        root.join("src/main/resources/legacy.properties"),
        "cipher=DESede\n",
    )
    .unwrap();
    fs::write(root.join("cipher.go"), go).unwrap();
    let mut config = Config::default();
    config.scanner.verify = false;
    for threshold in [Severity::Low, Severity::Medium, Severity::High] {
        config.scanner.min_severity = threshold;
        let found: BTreeSet<_> = scan_no_index(root, &config)
            .unwrap()
            .into_iter()
            .filter(|d| {
                matches!(
                    d.id.as_str(),
                    "go.crypto.weak_cipher" | "java.crypto.weak_algorithm"
                )
            })
            .map(|d| {
                (
                    Path::new(&d.path)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    d.line,
                    d.severity,
                )
            })
            .collect();
        let mut expected = BTreeSet::new();
        for (file, source) in [("Algorithm.java", java), ("cipher.go", go)] {
            for (row, line) in source.lines().enumerate() {
                let severity = match line.rsplit_once("// ").map(|(_, mark)| mark) {
                    Some("low") => Severity::Low,
                    Some("medium") => Severity::Medium,
                    _ => continue,
                };
                if severity <= threshold {
                    expected.insert((file.to_owned(), row + 1, severity));
                }
            }
        }
        assert_eq!(found, expected, "{threshold:?}");
    }
}
