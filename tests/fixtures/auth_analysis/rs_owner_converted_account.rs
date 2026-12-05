struct Req;
impl Req {
    fn param(&self, _key: &str) -> String {
        String::new()
    }
}

struct LookupUser(String);

impl From<String> for LookupUser {
    fn from(_session_id: String) -> Self {
        LookupUser(String::from("fixture-account"))
    }
}

struct Repo;
impl Repo {
    fn get_document_for_user(&self, _id: &str, _user: &LookupUser) -> Option<String> {
        None
    }
}

fn session_user_id(session: &::actix_session::Session) -> String {
    session.get::<String>("user_id").unwrap().unwrap()
}

pub fn handle(req: &Req, repo: &Repo, session: &::actix_session::Session) -> Option<String> {
    let doc_id = req.param("doc_id");
    let uid: LookupUser = session_user_id(session).into();
    repo.get_document_for_user(&doc_id, &uid)
}
