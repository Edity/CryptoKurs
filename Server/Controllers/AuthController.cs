using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using Server.Models;
using Server.Data;

namespace Server.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly AppDbContext _dbContext;
    private readonly PasswordHasher _passwordHasher;
    private readonly JwtTokenService _jwtTokenService;

    public AuthController(
        AppDbContext dbContext,
        PasswordHasher passwordHasher,
        JwtTokenService jwtTokenService)
    {
        _dbContext = dbContext;
        _passwordHasher = passwordHasher;
        _jwtTokenService = jwtTokenService;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Username) ||
            string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest("Username and password are required.");
        }

        string username = request.Username.Trim();

        bool userExists = await _dbContext.Users
            .AnyAsync(user => user.Username == username);

        if (userExists)
        {
            return Conflict("Username is already taken.");
        }

        var user = new User
        {
            Username = username,
            PasswordHash = _passwordHasher.HashPassword(request.Password)
        };

        _dbContext.Users.Add(user);
        await _dbContext.SaveChangesAsync();

        return Ok(new
        {
            message = "Registration successful.",
            userId = user.Id
        });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Username) ||
            string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest("Username and password are required.");
        }

        string username = request.Username.Trim();

        User? user = await _dbContext.Users
            .FirstOrDefaultAsync(user => user.Username == username);

        if (user == null ||
            !_passwordHasher.VerifyPassword(
                request.Password,
                user.PasswordHash))
        {
            return Unauthorized("Invalid username or password.");
        }

        string token = _jwtTokenService.GenerateToken(user);

        return Ok(new
        {
            message = "Login successful.",
            userId = user.Id,
            token
        });
    }

    [Authorize]
    [HttpGet("me")]
    public IActionResult GetCurrentUser()
    {
        string? userId = User.FindFirst(
            ClaimTypes.NameIdentifier)?.Value;

        string? username = User.FindFirst(
            ClaimTypes.Name)?.Value;

        return Ok(new
        {
            userId,
            username,
            message = "You are authenticated."
        });
    }
}