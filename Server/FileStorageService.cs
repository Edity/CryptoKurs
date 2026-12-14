
namespace Server;

public class FileStorageService
{
    private readonly string _storagePath;

    public FileStorageService(IWebHostEnvironment environment)
    {
        _storagePath = Path.Combine(
            environment.ContentRootPath,
            "Storage");

        Directory.CreateDirectory(_storagePath);
    }

    public async Task<string> SaveAsync(
        Stream fileStream,
        CancellationToken cancellationToken = default)
    {
        string fileId = Guid.NewGuid().ToString("N");
        string filePath = Path.Combine(_storagePath, fileId);

        await using var output = new FileStream(
            filePath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            81920,
            FileOptions.Asynchronous);

        await fileStream.CopyToAsync(output, cancellationToken);

        return fileId;
    }

    public string GetPath(string fileId)
    {
        return Path.Combine(_storagePath, fileId);
    }

    public bool Exists(string fileId)
    {
        return File.Exists(GetPath(fileId));
    }

    public void Delete(string fileId)
    {
        string path = GetPath(fileId);

        if (File.Exists(path))
            File.Delete(path);
    }
}