
using System.Net.Http.Json;

namespace Client;

public class FilesClient
{
    private readonly HttpClient _httpClient;

    public FilesClient(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public async Task<List<FileInfoDto>> GetFilesAsync(
        CancellationToken cancellationToken = default)
    {
        var files = await _httpClient.GetFromJsonAsync<List<FileInfoDto>>(
            "/api/files",
            cancellationToken);

        return files ?? new List<FileInfoDto>();
    }

    public async Task<UploadResponse?> UploadAsync(
        string filePath,
        string originalFileName,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath))
            throw new FileNotFoundException("File not found.", filePath);

        await using var fileStream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            81920,
            FileOptions.Asynchronous);

        using var content = new MultipartFormDataContent();
        using var fileContent = new StreamContent(fileStream);

        content.Add(fileContent, "file", originalFileName);

        var response = await _httpClient.PostAsync(
            "/api/files/upload",
            content,
            cancellationToken);

        response.EnsureSuccessStatusCode();

        return await response.Content.ReadFromJsonAsync<UploadResponse>(
            cancellationToken);
    }

    public async Task DownloadAsync(
        Guid fileId,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.GetAsync(
            $"/api/files/{fileId}/download",
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

        response.EnsureSuccessStatusCode();

        await using var input = await response.Content.ReadAsStreamAsync(
            cancellationToken);

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            81920,
            FileOptions.Asynchronous);

        await input.CopyToAsync(output, cancellationToken);
    }

    public async Task DeleteAsync(
        Guid fileId,
        CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.DeleteAsync(
            $"/api/files/{fileId}",
            cancellationToken);

        response.EnsureSuccessStatusCode();
    }
}

public class FileInfoDto
{
    public Guid Id { get; set; }

    public string OriginalFileName { get; set; } = string.Empty;

    public long Size { get; set; }

    public DateTime UploadedAt { get; set; }
}

public class UploadResponse
{
    public string Message { get; set; } = string.Empty;

    public Guid FileId { get; set; }

    public string FileName { get; set; } = string.Empty;

    public long Size { get; set; }
}