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
    recipient_id: String,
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

// Owner or recipient may read the row; anyone else leaves.
pub fn handle(req: &Req, repo: &Repo, session: &::actix_session::Session) -> Resp {
    let doc_id = req.param("doc_id");
    let uid = session_user_id(session);
    let doc = match repo.get_document(&doc_id) {
        Some(doc) => doc,
        None => return Resp::forbidden(),
    };
    let label = if doc.owner_id == uid {
        "owner"
    } else if doc.recipient_id == uid {
        "recipient"
    } else {
        return Resp::forbidden();
    };
    eprintln!("{label}");
    Resp::ok(&doc.body)
}
