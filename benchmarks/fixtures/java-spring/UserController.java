import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    @GetMapping("/users")
    @PreAuthorize("hasRole('USER')")
    @ResponseBody
    public String getUser(HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        Connection conn = DriverManager.getConnection("jdbc:mysql://db/app");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        return rs.toString();
    }

    @GetMapping("/ping")
    @PreAuthorize("hasRole('USER')")
    @ResponseBody
    public String ping(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }

    @GetMapping("/fetch")
    @PreAuthorize("hasRole('USER')")
    @ResponseBody
    public String fetch(HttpServletRequest request) throws Exception {
        String url = request.getParameter("url");
        new URL(url).openStream();
        return "ok";
    }
}
