use nyx_scanner::commands::index::build_index;
use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn write(root: &Path, path: &str, content: &str) -> PathBuf {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, content).unwrap();
    path
}

fn crypto_findings(diags: Vec<Diag>) -> Vec<(String, usize)> {
    let mut findings: Vec<_> = diags
        .into_iter()
        .filter(|diag| diag.id == "java.crypto.weak_algorithm")
        .map(|diag| {
            let file = Path::new(&diag.path).file_name().unwrap();
            (file.to_str().unwrap().to_owned(), diag.line)
        })
        .collect();
    findings.sort_unstable();
    findings
}

#[test]
fn java_classpath_crypto_uses_exact_loaded_keys_and_retains_literal_findings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let source = r#"
import java.security.MessageDigest;
import javax.crypto.Cipher;
import java.util.Properties;

class Crypto {
    Object weakDigest() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.weak", "SHA-256");
        // The resource takes precedence over the default.
        return MessageDigest.getInstance(algorithm); // finding
    }
    Object strongDigest() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.strong", "MD5");
        return MessageDigest.getInstance(algorithm);
    }
    Object weakCipher() throws Exception {
        java.util.Properties props = new java.util.Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("cipher.weak", "AES/GCM/NoPadding");
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance(algorithm); // finding
        return cipher;
    }
    Object strongCipher() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("cipher.strong", "DES/CBC/PKCS5Padding");
        return Cipher.getInstance(algorithm);
    }
    Object knownAbsentKey() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.missing", "MD5");
        return MessageDigest.getInstance(algorithm); // finding
    }
    Object unknownResource() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("absent.properties"));
        String algorithm = props.getProperty("digest.strong", "MD5");
        return MessageDigest.getInstance(algorithm);
    }
    Object dynamicKey(String key) throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty(key, "MD5");
        return MessageDigest.getInstance(algorithm);
    }
    Object effectfulDefault() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.weak", (String) props.setProperty("digest.weak", "SHA-256"));
        return MessageDigest.getInstance(algorithm);
    }
    Object mutatedReceiver() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        props.setProperty("digest.weak", "SHA-256");
        String algorithm = props.getProperty("digest.weak", "MD5");
        return MessageDigest.getInstance(algorithm);
    }
    Object overwrittenLocal() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.weak", "MD5");
        algorithm = "SHA-256";
        return MessageDigest.getInstance(algorithm);
    }
    Object customFactory() throws Exception {
        Properties props = new Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.weak", "SHA-256");
        return CustomFactory.getInstance(algorithm);
    }
    Object literal() throws Exception {
        return MessageDigest.getInstance("MD5"); // finding
    }

    static class CustomFactory {
        static Object getInstance(String name) { return name; }
    }
}
class InheritedFactory {
    static class MessageDigest {
        static Object getInstance(String name) { return name; }
    }
}
class ShadowedFactory extends InheritedFactory {
    Object digest() throws Exception {
        var props = new java.util.Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("digest.weak", "SHA-256");
        return MessageDigest.getInstance(algorithm);
    }
}

"#;
    write(root, "src/main/java/Crypto.java", source);
    write(
        root,
        "src/main/resources/crypto.properties",
        "# Declared algorithms\ndigest.weak = MD5\ndigest.strong = SHA-256\n\
         cipher.weak=DES/CBC/PKCS5Padding\ncipher.strong=AES/GCM/NoPadding\n",
    );

    let cfg = Config::default();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(line, _)| ("Crypto.java".into(), line + 1))
        .collect();
    assert_eq!(
        crypto_findings(scan_no_index(root, &cfg).unwrap()),
        expected
    );

    write(
        root,
        "another-module/src/main/resources/crypto.properties",
        "digest.weak=SHA-256\n",
    );
    assert_eq!(
        crypto_findings(scan_no_index(root, &cfg).unwrap()),
        [expected.last().unwrap().clone()],
        "a duplicate resource name should leave only the original literal rule"
    );
}

#[test]
fn java_classpath_crypto_invalidates_index_when_only_the_resource_changes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    let db = temp.path().join("index.db");
    for (class, key) in [("First", "a"), ("Second", "b")] {
        write(
            &root,
            &format!("src/main/java/{class}.java"),
            &format!(
                r#"class {class} {{
    Object createDigest() throws Exception {{
        var props = new java.util.Properties();
        props.load(this.getClass().getClassLoader().getResourceAsStream("crypto.properties"));
        String algorithm = props.getProperty("{key}", "SHA-512");
        return java.security.MessageDigest.getInstance(algorithm);
    }}
}}
"#
            ),
        );
    }
    let resource = write(
        &root,
        "src/main/resources/crypto.properties",
        "a=MD5\nb=SHA-256\n",
    );

    let cfg = Config::default();
    build_index("crypto", &root, &db, &cfg, false).unwrap();
    let pool = Indexer::init(&db).unwrap();
    let indexed = || {
        crypto_findings(
            scan_with_index_parallel("crypto", Arc::clone(&pool), &cfg, false, &root).unwrap(),
        )
    };
    let unindexed = || crypto_findings(scan_no_index(&root, &cfg).unwrap());

    assert_eq!(indexed(), [("First.java".into(), 6)]);
    assert_eq!(indexed(), unindexed());
    std::fs::write(&resource, "a=SHA-256\nb=MD5\n").unwrap();
    assert_eq!(indexed(), [("Second.java".into(), 6)]);
    assert_eq!(indexed(), unindexed());
    std::fs::remove_file(resource).unwrap();
    assert!(indexed().is_empty());
    assert_eq!(indexed(), unindexed());
}
