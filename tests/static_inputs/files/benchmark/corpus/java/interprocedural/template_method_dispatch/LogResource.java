package demo.logs;

import java.io.IOException;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;

@Path("/api/logs")
public class LogResource {
    private LogServer logServer;

    @GET
    @Path("/{attempt}/files/{name}")
    public byte[] getFile(@PathParam("attempt") String attempt, @PathParam("name") String fileName)
            throws IOException {
        return logServer.getFile(attempt, fileName);
    }
}
