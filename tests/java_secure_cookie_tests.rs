use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

fn assert_insecure_cookie_lines(code: &str) {
    let mut actual: Vec<_> = bench_run_ast_queries(
        code.as_bytes(),
        Path::new("src/CookieServlet.java"),
        &Config::default(),
    )
    .into_iter()
    .filter(|finding| finding.id == "java.config.insecure_cookie_secure")
    .map(|finding| finding.line)
    .collect();
    actual.sort_unstable();
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// insecure").then_some(index + 1))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn checks_explicit_secure_state_on_servlet_cookie_emission() {
    assert_insecure_cookie_lines(
        r#"import javax.servlet.http.HttpServletResponse;

class CookieServlet {
    void explicit(HttpServletResponse response) {
        javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("theme", "dark");
        cookie.setSecure(true);
        cookie.setSecure(false);
        cookie.setPath("/settings");
        response.addCookie(/* value */ (cookie)); // insecure
        cookie.setSecure(true);
    }

    void secure(HttpServletResponse response) {
        var cookie = new javax.servlet.http.Cookie("theme", "dark");
        cookie.setSecure(false);
        cookie.setSecure(true);
        response.addCookie(cookie);
    }

    void settingAfterEmission(HttpServletResponse response) {
        var cookie = new javax.servlet.http.Cookie("theme", "dark");
        cookie.setSecure(true);
        response.addCookie(cookie);
        cookie.setSecure(false);
    }

    void defaultState(HttpServletResponse response) {
        var cookie = new javax.servlet.http.Cookie("theme", "dark");
        response.addCookie(cookie);
    }
}
"#,
    );
    assert_insecure_cookie_lines(
        r#"import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponseWrapper;

class CookieServlet {
    void versionDependentEmpty(HttpServletResponseWrapper response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        cookie.setAttribute("sEcUrE", "");
        response.addCookie(cookie);
    }

    void versionDependentTrue(HttpServletResponseWrapper response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        cookie.setAttribute("Secure", "TRUE");
        response.addCookie(cookie);
    }

    void explicitAfterVersionDependentAttribute(HttpServletResponseWrapper response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setAttribute("Secure", "");
        cookie.setSecure(false);
        response.addCookie(cookie); // insecure
    }

    void removed(HttpServletResponseWrapper response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(true);
        cookie.setAttribute("Secure", null);
        cookie.setAttribute("SameSite", "Strict");
        response.addCookie(cookie); // insecure
    }

    void unknown(HttpServletResponseWrapper response, String attribute, boolean secure) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        cookie.setAttribute(attribute, "");
        response.addCookie(cookie);

        Cookie other = new Cookie("theme", "light");
        other.setSecure(false);
        other.setSecure(secure);
        response.addCookie(other);
    }
}
"#,
    );
}

#[test]
fn skips_unproven_cookie_receivers_and_object_state() {
    assert_insecure_cookie_lines(
        r#"import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

class CookieServlet {
    void unrelatedResponse(Preferences response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie);
    }

    void escaped(HttpServletResponse response, Preferences preferences) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        preferences.addCookie(cookie);
        response.addCookie(cookie);
    }

    void alias(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        Cookie alias = cookie;
        alias.setSecure(true);
        response.addCookie(cookie);
    }

    void multiDeclaratorAlias(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark"), alias = cookie;
        cookie.setSecure(false);
        alias.setSecure(true);
        response.addCookie(cookie);
    }

    void reassigned(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        cookie = new Cookie("theme", "light");
        response.addCookie(cookie);
    }

    void branching(HttpServletResponse response, boolean secure) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        if (secure) cookie.setSecure(true);
        response.addCookie(cookie);
    }

    void differentCookie(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(true);
        Cookie other = new Cookie("theme", "light");
        other.setSecure(false);
        response.addCookie(cookie);
    }

    void anonymousSubclass(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark") {
            public void setSecure(boolean flag) {}
        };
        cookie.setSecure(false);
        response.addCookie(cookie);
    }

    interface Preferences {
        void addCookie(Cookie cookie);
    }

    <HttpServletResponse extends Preferences> void typeParameter(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie);
    }

    static class ShadowedResponse {
        interface HttpServletResponse {
            void addCookie(Cookie cookie);
        }

        void send(HttpServletResponse response) {
            Cookie cookie = new Cookie("theme", "dark");
            cookie.setSecure(false);
            response.addCookie(cookie);
        }
    }

    static class ShadowedCookie {
        static class Cookie extends javax.servlet.http.Cookie {
            Cookie(String key, String value) { super(key, value); }
            public void setSecure(boolean secure) {}
        }

        void send(HttpServletResponse response) {
            Cookie cookie = new Cookie("theme", "dark");
            cookie.setSecure(false);
            response.addCookie(cookie);
        }
    }
}
"#,
    );
}

#[test]
fn checks_lexically_bound_servlet_types() {
    assert_insecure_cookie_lines(
        r#"import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

class CookieServlet {
    private final HttpServletResponse response;
    private final Preferences preferences = new Preferences();

    CookieServlet(HttpServletResponse response) { this.response = response; }

    void laterServletLocal(HttpServletResponse actual) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        preferences.addCookie(cookie);
        HttpServletResponse preferences = actual;
    }

    void laterUnrelatedLocal(Preferences actual) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie); // insecure
        Preferences response = actual;
    }

    void unrelatedLoopLocal(Preferences actual, boolean repeat) {
        for (Preferences response = actual; repeat;) {
            Cookie cookie = new Cookie("theme", "dark");
            cookie.setSecure(false);
            response.addCookie(cookie);
            break;
        }
    }

    void servletLoopLocal(HttpServletResponse actual, boolean repeat) {
        for (HttpServletResponse current = actual; repeat;) {
            Cookie cookie = new Cookie("theme", "dark");
            cookie.setSecure(false);
            current.addCookie(cookie); // insecure
            break;
        }
    }

    void patternLocal(Object candidate) {
        if (candidate instanceof Preferences response) {
            Cookie cookie = new Cookie("theme", "dark");
            cookie.setSecure(false);
            response.addCookie(cookie);
        }
    }

    void patternGuard(Object candidate) {
        if (!(candidate instanceof Preferences response)) return;
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie);
    }

    void typeNameDeclaredAfterParameter(HttpServletResponse actual) {
        class HttpServletResponse {}
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        actual.addCookie(cookie); // insecure
    }

    void qualifiedMemberCookie(Owner owner, HttpServletResponse actual) {
        Cookie cookie = owner.new Cookie("theme", "dark");
        cookie.setSecure(false);
        actual.addCookie(cookie);
    }

    static class Preferences {
        void addCookie(Cookie cookie) {}
    }

    static class Owner {
        class Cookie extends javax.servlet.http.Cookie {
            Cookie(String name, String value) { super(name, value); }
            @Override public void setSecure(boolean secure) {}
        }
    }
}

class Base {
    static class HttpServletResponse {
        void addCookie(Cookie cookie) {}
    }
}

class Intermediate extends Base {}

class InheritedResponse extends Intermediate {
    void send(HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie);
    }

    void qualified(javax.servlet.http.HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", "dark");
        cookie.setSecure(false);
        response.addCookie(cookie); // insecure
    }
}
"#,
    );
}
