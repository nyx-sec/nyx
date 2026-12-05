use nyx_scanner::ast::bench_run_ast_queries;
use nyx_scanner::utils::config::Config;
use std::path::Path;

fn assert_findings(source: &str, rule: &str) {
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# finding"))
        .map(|(line, _)| line + 1)
        .collect();
    let mut actual =
        bench_run_ast_queries(source.as_bytes(), Path::new("app.py"), &Config::default())
            .into_iter()
            .filter(|diag| diag.id == rule)
            .map(|diag| diag.line)
            .collect::<Vec<_>>();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{rule}\n{source}");
}

#[test]
fn identifies_weak_rng_in_session_values() {
    assert_findings(
        r#"
import random
import random as rng
import base64
from random import getrandbits as bits
from random import Random as Generator

def remember(response, session, cookie):
    value = str(random.normalvariate(0, 1))[2:]  # finding
    session[cookie] = value
    response.set_cookie(cookie, str(base64.b64encode(rng.randbytes(32))))  # finding
    response.set_cookie(cookie, str(random.getrandbits(32)))  # finding
    response.set_cookie(cookie, str(random.randint(0, 2**32)))  # finding
    response.set_cookie(cookie, str(random.random()))  # finding
    response.set_cookie(cookie, str(bits(32)))  # finding
    response.set_cookie(cookie, str(rng.Random().randrange(100)))  # finding
    generator = Generator()
    response.set_cookie(cookie, str(generator.getrandbits(32)))  # finding

def local_import():
    from random import choice as pick
    return pick(['token1', 'token2'])  # finding

def shuffled_token(response):
    characters = list()
    characters.extend('abcdef')
    random.shuffle(characters)  # finding
    response.set_cookie('session', ''.join(characters))
"#,
        "py.crypto.insecure_random",
    );
}

#[test]
fn keeps_benign_sampling_and_secure_or_unrelated_rngs_quiet() {
    assert_findings(
        r#"
import random
import secrets
import time
import numpy as np
from random import SystemRandom as SecureGenerator

def sample_for_metrics(maybe_emit, items):
    value = random.random()
    if value < 0.1:
        maybe_emit()
    time.sleep(random.uniform(0, 1))
    random.shuffle([1, 2, 3])
    random.sample(items, 2)
    selected = random.sample(items, 2)
    return len(selected)

def shuffle_locally():
    numbers = [1, 2, 3]
    random.shuffle(numbers)
    return len(numbers)

def secure_token():
    generator = SecureGenerator()
    return (
        secrets.token_hex(16),
        secrets.choice('abc'),
        random.SystemRandom().getrandbits(32),
        generator.getrandbits(32),
    )

def parameter_shadow(random):
    return random.getrandbits(32)

def reassigned_instance():
    rng = random.Random()
    rng = random.SystemRandom()
    return rng.getrandbits(32)

def dead_import_in_other_function():
    import random as scoped

def unrelated_alias():
    return scoped.getrandbits(32)

def rebound_alias():
    from random import randint as pick
    pick = secrets.randbelow
    return pick(32)

def relative_import():
    from .random import getrandbits
    return getrandbits(32)

def unrelated_package():
    return np.random.randint(0, 2**32)
"#,
        "py.crypto.insecure_random",
    );
}

#[test]
fn identifies_weak_hash_factory_algorithms_through_real_imports() {
    assert_findings(
        r#"
import hashlib
import hashlib as digest
from hashlib import new as make_digest

def store_password(password, stream):
    h = hashlib.new('md5')  # finding
    h.update(password)
    stream.write(h.digest())

def hash_for_auth(data):
    return digest.new(data=data, name="SHA1").hexdigest()  # finding

def alias(data):
    return make_digest((r"M" "D5"), data).digest()  # finding

def later_line(data):
    from hashlib import new
    return new(  # finding
        # Algorithm name can follow a comment.
        'sha1', data,
    ).digest()

def unrelated_factory(digest, data):
    return digest.new('md5', data).digest()

def modern(data, choice):
    return (
        hashlib.new('sha256', data).digest(),
        digest.new(name='sha384', data=data).digest(),
        make_digest('sha512', data).digest(),
        make_digest('blake2b', data).digest(),
        make_digest(choice, b'md5').digest(),
        make_digest('sha256', b'md5').digest(),
    )

def cache_version(data):
    return hashlib.new('md5', data, usedforsecurity=False).hexdigest()

def response_version(response, data):
    response.headers.set('ETag', hashlib.new('md5', data).hexdigest())
"#,
        "py.crypto.weak_digest",
    );
}
