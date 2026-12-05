use nyx_scanner::commands::index::build_index;
use nyx_scanner::commands::scan::scan_with_index_parallel;
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::Severity;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use std::{collections::BTreeSet, fs, path::Path, sync::Arc};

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
        Cipher.getInstance(/* selected transformation */ ("DESede"), "RC4"); // low
        Cipher.getInstance("AES", "MD5");
        MessageDigest.getInstance("DESede");
        Local.getInstance("DESede");
    }
    Object configured() throws Exception {
        Properties cfg = new Properties();
        cfg.load(this.getClass().getClassLoader().getResourceAsStream("legacy.properties"));
        String name = cfg.getProperty("cipher");
        return Cipher.getInstance(name); // low
    }
    static Object exportedDigest() throws Exception {
        return MessageDigest.getInstance("MD5"); // medium
    }
    static java.util.function.Function<Local, Object> localFactory() {
        return Cipher -> Cipher.getInstance("DESede");
    }
    static Object conditionalFactory(Object value) {
        if (value instanceof Local Cipher)
            return Cipher.getInstance("DESede");
        return null;
    }
    static class Local { static Object getInstance(String s) { return s; } }
}
class Base { protected Algorithm.Local Cipher; }
class Bar extends Base {
    Object create() { return Cipher.getInstance("DESede"); }
}
record Row(Algorithm.Local Cipher) {
    Object create() { return Cipher.getInstance("DESede"); }
}
class Registry {
    static class javax { static class crypto { static class Cipher {
        static Object getInstance(String s) { return s; }
    } } }
    Object create() { return javax.crypto.Cipher.getInstance("DESede"); }
}
"#;
    let go = r#"package cryptoexample
import d "crypto/des"
import "crypto/rc4"
type local struct{}
func (local) NewTripleDESCipher([]byte) {}
func configure(key []byte) {
    d.NewTripleDESCipher(key) // low
    (d.NewTripleDESCipher)(key) // low
    _ = d.NewTripleDESCipher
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
    let db_dir = tempfile::tempdir().unwrap();
    for threshold in [Severity::Low, Severity::Medium, Severity::High] {
        config.scanner.min_severity = threshold;
        let db = db_dir.path().join(format!("{threshold:?}.db"));
        build_index("crypto", root, &db, &config, false).unwrap();
        let pool = Indexer::init(&db).unwrap();
        let indexed =
            || scan_with_index_parallel("crypto", Arc::clone(&pool), &config, false, root).unwrap();
        let scans = [scan_no_index(root, &config).unwrap(), indexed(), indexed()];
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
        for diags in scans {
            let found: BTreeSet<_> = diags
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
            assert_eq!(found, expected, "{threshold:?}");
        }
    }
}
