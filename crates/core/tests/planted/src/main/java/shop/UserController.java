package shop;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/users")
    public Object find(@RequestParam String name) {
        String q = "select * from users where name = '" + name + "'";
        return jdbcTemplate.queryForList(q);
    }

    @GetMapping("/users-safe")
    public Object findSafe(@RequestParam String name) {
        return jdbcTemplate.queryForList("select * from users where name = ?", name);
    }
}
