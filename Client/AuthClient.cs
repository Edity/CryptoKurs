
using System.Net.Http.Json;

namespace Client;

public class AuthClient
{
    private readonly HttpClient _httpClient;

    public AuthClient(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public async Task<string?> LoginAsync(
        string username,
        string password)
    {
        var request = new
        {
            Username = username,
            Password = password
        };

        var response = await _httpClient.PostAsJsonAsync(
            "/api/auth/login",
            request);

        if (!response.IsSuccessStatusCode)
            return null;

        var result = await response.Content
            .ReadFromJsonAsync<LoginResponse>();

        return result?.Token;
    }

    public async Task<bool> RegisterAsync(
        string username,
        string password)
    {
        var request = new
        {
            Username = username,
            Password = password
        };

        var response = await _httpClient.PostAsJsonAsync(
            "/api/auth/register",
            request);

        return response.IsSuccessStatusCode;
    }

    private class LoginResponse
    {
        public string Token { get; set; } = string.Empty;
    }
}