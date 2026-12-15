
using System.Net.Http.Headers;

namespace Client;

public class ApiClient : IDisposable
{
    private readonly HttpClient _httpClient;

    public HttpClient Http => _httpClient;

    public ApiClient(string serverUrl)
    {
        _httpClient = new HttpClient
        {
            BaseAddress = new Uri(serverUrl)
        };
    }

    public void SetToken(string token)
    {
        _httpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", token);
    }

    public void ClearToken()
    {
        _httpClient.DefaultRequestHeaders.Authorization = null;
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}