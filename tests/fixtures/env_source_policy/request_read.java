class RequestRead {
    // A CGI server fills QUERY_STRING from the request.
    void runQuery() throws Exception {
        String query = System.getenv("QUERY_STRING");
        Runtime.getRuntime().exec(query);
    }
}
