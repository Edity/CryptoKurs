
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using Server.Data;
using Server.Models;

namespace Server.Controllers;

[ApiController]
[Route("api/files")]
[Authorize]
public class FilesController : ControllerBase
{
    private readonly AppDbContext _dbContext;
    private readonly FileStorageService _fileStorage;

    public FilesController(
        AppDbContext dbContext,
        FileStorageService fileStorage)
    {
        _dbContext = dbContext;
        _fileStorage = fileStorage;
    }

    [HttpPost("upload")]
    [RequestSizeLimit(100_000_000)]
    public async Task<IActionResult> Upload(
        IFormFile file,
        CancellationToken cancellationToken)
    {
        if (file == null || file.Length == 0)
            return BadRequest("File is empty.");

        string? userIdValue =
            User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!Guid.TryParse(userIdValue, out Guid userId))
            return Unauthorized();

        string originalFileName =
            Path.GetFileName(file.FileName);

        if (string.IsNullOrWhiteSpace(originalFileName))
            return BadRequest("Invalid file name.");

        string storageId;

        await using (var input = file.OpenReadStream())
        {
            storageId = await _fileStorage.SaveAsync(
                input,
                cancellationToken);
        }

        var record = new FileRecord
        {
            UserId = userId,
            OriginalFileName = originalFileName,
            StoragePath = storageId,
            Size = file.Length,
            UploadedAt = DateTime.UtcNow
        };

        try
        {
            _dbContext.Files.Add(record);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch
        {
            _fileStorage.Delete(storageId);
            throw;
        }

        return Ok(new
        {
            message = "File uploaded successfully.",
            fileId = record.Id,
            fileName = record.OriginalFileName,
            size = record.Size
        });
    }

    [HttpGet]
    public async Task<IActionResult> GetFiles(
        CancellationToken cancellationToken)
    {
        string? userIdValue =
            User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!Guid.TryParse(userIdValue, out Guid userId))
            return Unauthorized();

        var files = await _dbContext.Files
            .Where(file => file.UserId == userId)
            .OrderByDescending(file => file.UploadedAt)
            .Select(file => new
            {
                file.Id,
                file.OriginalFileName,
                file.Size,
                file.UploadedAt
            })
            .ToListAsync(cancellationToken);

        return Ok(files);
    }

    [HttpGet("{id:guid}/download")]
    public async Task<IActionResult> Download(
        Guid id,
        CancellationToken cancellationToken)
    {
        string? userIdValue =
            User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!Guid.TryParse(userIdValue, out Guid userId))
            return Unauthorized();

        var file = await _dbContext.Files
            .FirstOrDefaultAsync(
                item => item.Id == id && item.UserId == userId,
                cancellationToken);

        if (file == null)
            return NotFound("File not found.");

        string path = _fileStorage.GetPath(file.StoragePath);

        if (!System.IO.File.Exists(path))
            return NotFound("Physical file not found.");

        var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            81920,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        return File(
            stream,
            "application/octet-stream",
            file.OriginalFileName);
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(
        Guid id,
        CancellationToken cancellationToken)
    {
        string? userIdValue =
            User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!Guid.TryParse(userIdValue, out Guid userId))
            return Unauthorized();

        var file = await _dbContext.Files
            .FirstOrDefaultAsync(
                item => item.Id == id && item.UserId == userId,
                cancellationToken);

        if (file == null)
            return NotFound("File not found.");

        _fileStorage.Delete(file.StoragePath);

        _dbContext.Files.Remove(file);

        await _dbContext.SaveChangesAsync(cancellationToken);

        return Ok(new
        {
            message = "File deleted successfully."
        });
    }
}