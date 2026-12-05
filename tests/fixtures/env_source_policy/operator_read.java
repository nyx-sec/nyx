class OperatorRead {
    // The variable is named by a literal no server fills: operator input.
    void runTool() throws Exception {
        String tool = System.getenv("APP_TOOL");
        Runtime.getRuntime().exec(tool);
    }
}
