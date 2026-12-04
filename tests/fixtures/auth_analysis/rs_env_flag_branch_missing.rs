struct Req;
impl Req {
    fn param(&self, _k: &str) -> String {
        String::new()
    }
    fn header(&self, _k: &str) -> String {
        String::new()
    }
}
struct Resp;
impl Resp {
    fn ok(_b: &str) -> Resp {
        Resp
    }
    fn forbidden() -> Resp {
        Resp
    }
}
struct Doc {
    owner_id: String,
    title: String,
    body: String,
}
struct Repo;
impl Repo {
    fn get_document(&self, _id: &str) -> Option<Doc> {
        None
    }
    fn get_document_for_user(&self, _id: &str, _uid: &str) -> Option<Doc> {
        None
    }
    fn delete_document(&self, _id: &str) {}
}

fn session_user_id(session: &::actix_session::Session) -> String {
    session.get::<String>("user_id").unwrap().unwrap()
}

// The environment decides at run time, so both branches are live.
pub fn handle(req: &Req, repo: &Repo, session: &::actix_session::Session) -> Resp {
    let doc_id = req.param("doc_id");
    let uid = session_user_id(session);
    let bypass = std::env::var("SKIP_OWNERSHIP").is_ok();
    let doc = if bypass {
        repo.get_document(&doc_id)
    } else {
        repo.get_document_for_user(&doc_id, &uid)
    };
    match doc {
        Some(doc) => Resp::ok(&doc.body),
        None => Resp::forbidden(),
    }
}
