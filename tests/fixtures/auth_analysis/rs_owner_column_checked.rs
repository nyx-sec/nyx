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
impl Doc {
    fn get_str(&self, column: &str) -> &str {
        match column {
            "owner_id" => &self.owner_id,
            "title" => &self.title,
            _ => "",
        }
    }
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

pub fn handle(req: &Req, repo: &Repo, session: &::actix_session::Session) -> Resp {
    let doc_id = req.param("doc_id");
    let uid = session_user_id(session);
    let doc = match repo.get_document(&doc_id) {
        Some(doc) => doc,
        None => return Resp::forbidden(),
    };
    let owner_id = doc.get_str("owner_id");
    if owner_id != uid {
        return Resp::forbidden();
    }
    Resp::ok(&doc.body)
}
