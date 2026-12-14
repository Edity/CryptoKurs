using Server.Models;

namespace Server;

public class UserStore
{
    private readonly List<User> _users = new();

    public User? FindByUsername(string username)
    {
        return _users.FirstOrDefault(
            user => user.Username == username);
    }

    public void Add(User user)
    {
        _users.Add(user);
    }
}