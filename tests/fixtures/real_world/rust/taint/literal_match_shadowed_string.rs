use axum::extract::Path;
struct String { incoming: std::string::String }
impl String {fn as_str(&self)->&str {"title"} fn to_string(&self)->std::string::String { self.incoming.clone() } }
fn read(Path(choice):Path<String>){
 let name=match choice.as_str() {"title"|"name"=>choice.to_string(),_=>std::string::String::from("title")};
 let statement=format!("select {} from items",name);
 let _=sqlx::query(&statement);
}
