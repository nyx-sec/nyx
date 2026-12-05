use actix_web::{HttpRequest as Inbound, HttpResponse as Reply};

fn from_cookie(request: Inbound) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

fn from_header(request: Inbound) -> Reply {
    let level = request.headers().get("X-Team-Role").unwrap().to_str().unwrap();
    if level != "administrator" {
        Reply::Unauthorized().finish()
    } else {
        Reply::Accepted().finish()
    }
}

fn cosmetic(request: Inbound) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::NoContent().finish()
    }
}

fn unrelated_key(request: Inbound) -> Reply {
    if request.cookie("view").unwrap().value() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

fn protected(request: Inbound, _who: AdminGuard) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

fn only_staff(request: Inbound) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

fn configure(cfg: &mut actix_web::web::ServiceConfig) {
    use actix_web::web;
    cfg.service(web::scope("/staff").wrap(require_admin)
        .route("/view", web::get().to(only_staff))
        .route("/status", web::get().to(from_header)));
    cfg.route("/status", web::get().to(from_header));
}
