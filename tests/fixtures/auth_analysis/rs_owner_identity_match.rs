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

fn actor_id(identity: &::actix_identity::Identity) -> Option<String> {
    identity.id().ok()
}

pub fn handle(req: &Req, repo: &Repo, identity: &::actix_identity::Identity) -> Resp {
    let uid = match actor_id(identity) {
        Some(sub) => sub,
        None => return Resp::forbidden(),
    };
    let doc_id = req.param("doc_id");
    match repo.get_document_for_user(&doc_id, &uid) {
        Some(doc) => Resp::ok(&doc.body),
        None => Resp::forbidden(),
    }
}
