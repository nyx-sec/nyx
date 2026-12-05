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

fn protected(request: Inbound, _who: StaffOnly) -> Reply {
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

#[actix_web::get("/visible")]
async fn visible(request: Inbound) -> Reply {
    if "manager" == request.cookie("team-role").unwrap().value() {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

#[actix_web::get("/staff", guard = "staff_only")]
async fn guarded_route(request: Inbound) -> Reply {
    if "manager" == request.cookie("team-role").unwrap().value() {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

#[project::require_role("manager")]
async fn guarded_handler(request: Inbound) -> Reply {
    if "manager" == request.cookie("team-role").unwrap().value() {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

async fn proxy_header(request: Inbound) -> Reply {
    if request.headers().get("X-Auth-Request-Role").unwrap().to_str().unwrap() == "manager" {
        Reply::Ok().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

use actix_web::HttpRequest as AdminGuard;

async fn extractor_alias(request: AdminGuard) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::NoContent().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

async fn shares_name(request: Inbound) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::NoContent().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

async fn public_resource(request: Inbound) -> Reply {
    if request.cookie("team-role").unwrap().value() == "manager" {
        Reply::NoContent().finish()
    } else {
        Reply::Forbidden().finish()
    }
}

mod nested {
    pub async fn shares_name() {}
}

fn configure_other_routes(cfg: &mut actix_web::web::ServiceConfig) {
    use actix_web::web;
    cfg.route("/extractor", web::get().to(extractor_alias));
    cfg.service(web::scope("/staff").wrap(require_admin)
        .route("/other", web::get().to(nested::shares_name))
        .route("/locked", web::get().to(public_resource)));
    cfg.service(web::resource("/open").to(public_resource));
}
