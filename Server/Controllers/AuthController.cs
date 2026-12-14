using Microsoft.AspNetCore.Mvc;
using Server.Models;

namespace Server.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly UserStore _userStore;
    private readonly PasswordHasher _passwordHasher;

    public AuthController(
        UserStore userStore,
        PasswordHasher passwordHasher)
    {
        _userStore = userStore;
        _passwordHasher = passwordHasher;
    }

    [HttpPost("register")]
    public IActionResult Register(RegisterRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Username) ||
            string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest("Username and password are required.");
        }

        if (_userStore.FindByUsername(request.Username) != null)
        {
            return Conflict("Username is already taken.");
        }

        string passwordHash =
            _passwordHasher.HashPassword(request.Password);

        var user = new User
        {
            Username = request.Username,
            PasswordHash = passwordHash
        };

        _userStore.Add(user);

        return Ok(new
        {
            message = "Registration successful.",
            userId = user.Id
        });
    }
    [HttpPost("login")]
    public IActionResult Login(LoginRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Username) ||
            string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest("Username and password are required.");
        }

        User? user = _userStore.FindByUsername(request.Username);

        if (user == null ||
            !_passwordHasher.VerifyPassword(
                request.Password,
                user.PasswordHash))
        {
            return Unauthorized("Invalid username or password.");
        }

        return Ok(new
        {
            message = "Login successful.",
            userId = user.Id
        });
    }
}