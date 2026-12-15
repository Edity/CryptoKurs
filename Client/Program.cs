
Console.OutputEncoding = System.Text.Encoding.UTF8;

string serverUrl = "http://localhost:5000";

using var apiClient = new Client.ApiClient(serverUrl);

var authClient = new Client.AuthClient(apiClient.Http);
var filesClient = new Client.FilesClient(apiClient.Http);

var cryptoClient = new Client.CryptoClient();

var secureFilesClient = new Client.SecureFilesClient(
    cryptoClient,
    filesClient);

bool isRunning = true;

while (isRunning)
{
    Console.Clear();


    Console.WriteLine("          Добро пожаловать!");
    Console.WriteLine();
    Console.WriteLine("  1. Регистрация");
    Console.WriteLine("  2. Авторизация");
    Console.WriteLine("  0. Выход");
    Console.WriteLine();

    Console.Write("Выберите действие: ");

    string? choice = Console.ReadLine();

    switch (choice)
    {
        case "1":
            Console.Write("Имя пользователя: ");
            string username = Console.ReadLine() ?? "";

            Console.Write("Пароль: ");
            string password = Console.ReadLine() ?? "";

            bool registered = await authClient.RegisterAsync(
                username,
                password);

            if (registered)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("Регистрация успешна!");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("Не удалось зарегистрироваться.");
            }

            Console.ResetColor();
            break;

        case "2":
            Console.Write("Имя пользователя: ");
            string loginUsername = Console.ReadLine() ?? "";

            Console.Write("Пароль: ");
            string loginPassword = Console.ReadLine() ?? "";

            string? token = await authClient.LoginAsync(
                loginUsername,
                loginPassword);

            if (token != null)
            {
                apiClient.SetToken(token);
                
                var files = await filesClient.GetFilesAsync();
                Console.WriteLine($"Ваших файлов на сервере: {files.Count}");
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("Авторизация успешна!");
                Console.ResetColor();
                await ShowFilesMenuAsync(filesClient, secureFilesClient);
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("Неверное имя пользователя или пароль.");
                Console.ResetColor();
            }

            break;

        case "0":
            isRunning = false;
            break;

        default:
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("Неизвестная команда.");
            Console.ResetColor();
            break;
    }

    if (isRunning)
    {
        Console.WriteLine();
        Console.WriteLine("Нажмите любую клавишу...");
        Console.ReadKey();
    }
}

Console.WriteLine("До свидания!");

static async Task ShowFilesMenuAsync(
    Client.FilesClient filesClient,
    Client.SecureFilesClient secureFilesClient)
{
    bool isRunning = true;

    while (isRunning)
    {
        Console.Clear();

        Console.WriteLine("          МОИ ФАЙЛЫ");
        Console.WriteLine();
        Console.WriteLine("1. Показать список файлов");
        Console.WriteLine("2. Загрузить файл");
        Console.WriteLine("3. Скачать файл");
        Console.WriteLine("4. Удалить файл");
        Console.WriteLine("0. Выйти из аккаунта");
        Console.WriteLine();
        Console.Write("Выберите действие: ");

        string? choice = Console.ReadLine();

        switch (choice)
        {
            case "1":
                var files = await filesClient.GetFilesAsync();

                Console.WriteLine();

                if (files.Count == 0)
                {
                    Console.WriteLine("Файлов пока нет.");
                }
                else
                {
                    for (int i = 0; i < files.Count; i++)
                    {
                        var file = files[i];

                        Console.WriteLine($"[{i + 1}] {file.OriginalFileName}");
                        Console.WriteLine($"    Размер: {FormatFileSize(file.Size)}");
                        Console.WriteLine($"    Загружен: {file.UploadedAt.ToLocalTime():dd.MM.yyyy HH:mm}");
                        Console.WriteLine();
                    }
                }

                break;

            case "2":
                Console.Write("Путь к файлу: ");
                string filePath = Console.ReadLine() ?? "";

                if (!File.Exists(filePath))
                {
                    Console.WriteLine("Файл не найден.");
                    break;
                }

                Console.Write("Пароль для шифрования: ");
                string password = Console.ReadLine() ?? "";

                if (string.IsNullOrWhiteSpace(password))
                {
                    Console.WriteLine("Пароль не может быть пустым.");
                    break;
                }

                Console.WriteLine();
                Console.WriteLine("Выберите алгоритм шифрования:");
                Console.WriteLine("1. RC5");
                Console.WriteLine("2. RC6");
                Console.Write("Ваш выбор: ");

                string algorithmChoice = Console.ReadLine() ?? "";

                Crypto.CipherAlgorithm algorithm = Crypto.CipherAlgorithm.RC6;

                switch (algorithmChoice)
                {
                    case "1":
                        algorithm = Crypto.CipherAlgorithm.RC5;
                        break;

                    case "2":
                        algorithm = Crypto.CipherAlgorithm.RC6;
                        break;

                    default:
                        Console.WriteLine("Неизвестный алгоритм.");
                        break;
                }

                if (algorithmChoice != "1" && algorithmChoice != "2")
                    break;
                
                int wordSize = 32;

                if (algorithm == Crypto.CipherAlgorithm.RC5)
                {
                    Console.WriteLine();
                    Console.WriteLine("Выберите размер слова RC5:");
                    Console.WriteLine("1. 16 бит");
                    Console.WriteLine("2. 32 бита");
                    Console.WriteLine("3. 64 бита");
                    Console.Write("Ваш выбор: ");

                    string wordSizeChoice = Console.ReadLine() ?? "";

                    switch (wordSizeChoice)
                    {
                        case "1":
                            wordSize = 16;
                            break;
                        case "2":
                            wordSize = 32;
                            break;
                        case "3":
                            wordSize = 64;
                            break;
                        default:
                            Console.WriteLine("Неизвестный размер слова.");
                            break;
                    }

                    if (wordSizeChoice is not ("1" or "2" or "3"))
                        break;
                }
                Console.WriteLine();
                Console.WriteLine("Выберите режим шифрования:");
                Console.WriteLine("1. ECB");
                Console.WriteLine("2. CBC");
                Console.WriteLine("3. CFB");
                Console.WriteLine("4. OFB");
                Console.WriteLine("5. CTR");
                Console.WriteLine("6. PCBC");
                Console.WriteLine("7. RandomDelta");
                Console.Write("Ваш выбор: ");

                string modeChoice = Console.ReadLine() ?? "";

                Crypto.CipherMode mode = Crypto.CipherMode.CBC;

                switch (modeChoice)
                {
                    case "1":
                        mode = Crypto.CipherMode.ECB;
                        break;
                    case "2":
                        mode = Crypto.CipherMode.CBC;
                        break;
                    case "3":
                        mode = Crypto.CipherMode.CFB;
                        break;
                    case "4":
                        mode = Crypto.CipherMode.OFB;
                        break;
                    case "5":
                        mode = Crypto.CipherMode.CTR;
                        break;
                    case "6":
                        mode = Crypto.CipherMode.PCBC;
                        break;
                    case "7":
                        mode = Crypto.CipherMode.RandomDelta;
                        break;
                    default:
                        Console.WriteLine("Неизвестный режим.");
                        break;
                }

                if (modeChoice is not ("1" or "2" or "3" or "4" or "5" or "6" or "7"))
                    break;

                Console.WriteLine();
                Console.WriteLine("Выберите способ дополнения:");
                Console.WriteLine("1. Zeros");
                Console.WriteLine("2. ANSI X9.23");
                Console.WriteLine("3. PKCS7");
                Console.WriteLine("4. ISO10126");
                Console.Write("Ваш выбор: ");

                string paddingChoice = Console.ReadLine() ?? "";

                Crypto.PaddingMode padding = Crypto.PaddingMode.PKCS7;

                switch (paddingChoice)
                {
                    case "1":
                        padding = Crypto.PaddingMode.Zeros;
                        break;
                    case "2":
                        padding = Crypto.PaddingMode.ANSIX923;
                        break;
                    case "3":
                        padding = Crypto.PaddingMode.PKCS7;
                        break;
                    case "4":
                        padding = Crypto.PaddingMode.ISO10126;
                        break;
                    default:
                        Console.WriteLine("Неизвестный способ дополнения.");
                        break;
                }

                if (paddingChoice is not ("1" or "2" or "3" or "4"))
                    break;

                var result = await secureFilesClient.UploadEncryptedFileAsync(
                    filePath,
                    password,
                    algorithm,
                    wordSize,
                    20,
                    mode,
                    padding);

                if (result != null)
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("Файл успешно зашифрован и загружен!");
                    Console.ResetColor();

                    Console.WriteLine($"ID файла: {result.FileId}");
                }

                break;
            
            case "3":
                var filesForDownload = await filesClient.GetFilesAsync();

                if (filesForDownload.Count == 0)
                {
                    Console.WriteLine("Нет файлов для скачивания.");
                    break;
                }

                Console.WriteLine("Ваши файлы:");

                for (int i = 0; i < filesForDownload.Count; i++)
                {
                    Console.WriteLine(
                        $"[{i + 1}] {filesForDownload[i].OriginalFileName}");
                }

                Console.WriteLine();
                Console.Write("Введите номер файла: ");

                string fileNumberText = Console.ReadLine() ?? "";

                if (!int.TryParse(fileNumberText, out int fileNumber) ||
                    fileNumber < 1 ||
                    fileNumber > filesForDownload.Count)
                {
                    Console.WriteLine("Некорректный номер файла.");
                    break;
                }

                Guid fileId = filesForDownload[fileNumber - 1].Id;

                Console.Write("Папка для сохранения файла: ");
                string outputDirectory = Console.ReadLine() ?? "";

                if (!Directory.Exists(outputDirectory))
                {
                    Console.WriteLine("Указанная папка не существует.");
                    break;
                }

                string originalName = filesForDownload[fileNumber - 1].OriginalFileName;

                string fileName = Path.GetFileNameWithoutExtension(originalName)
                    + "_down"
                    + Path.GetExtension(originalName);

                string outputPath = Path.Combine(outputDirectory, fileName);

                int counter = 1;

                while (File.Exists(outputPath))
                {
                    fileName = Path.GetFileNameWithoutExtension(originalName)
                        + $"_down_{counter}"
                        + Path.GetExtension(originalName);

                    outputPath = Path.Combine(outputDirectory, fileName);
                    counter++;
                }

                Console.Write("Пароль для расшифровки: ");
                string decryptPassword = Console.ReadLine() ?? "";

                try
                {
                    await secureFilesClient.DownloadAndDecryptFileAsync(
                        fileId,
                        outputPath,
                        decryptPassword);

                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("Файл успешно скачан и расшифрован!");
                    Console.ResetColor();
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"Ошибка: {ex.Message}");
                    Console.ResetColor();
                }

                break;

            case "4":
                var filesForDelete = await filesClient.GetFilesAsync();

                if (filesForDelete.Count == 0)
                {
                    Console.WriteLine("Нет файлов для удаления.");
                    break;
                }

                Console.WriteLine("Ваши файлы:");

                for (int i = 0; i < filesForDelete.Count; i++)
                {
                    Console.WriteLine(
                        $"[{i + 1}] {filesForDelete[i].OriginalFileName}");
                }

                Console.WriteLine();
                Console.Write("Введите номер файла для удаления: ");

                string deleteNumberText = Console.ReadLine() ?? "";

                if (!int.TryParse(deleteNumberText, out int deleteNumber) ||
                    deleteNumber < 1 ||
                    deleteNumber > filesForDelete.Count)
                {
                    Console.WriteLine("Некорректный номер файла.");
                    break;
                }

                Guid deleteId = filesForDelete[deleteNumber - 1].Id;

                Console.Write("Вы уверены, что хотите удалить файл? (да/нет): ");
                string confirmation = Console.ReadLine() ?? "";

                if (confirmation.Equals("да", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        await secureFilesClient.DeleteFileAsync(deleteId);

                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine("Файл успешно удалён!");
                        Console.ResetColor();
                    }
                    catch (Exception ex)
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine($"Ошибка удаления: {ex.Message}");
                        Console.ResetColor();
                    }
                }
                else
                {
                    Console.WriteLine("Удаление отменено.");
                }

                break;

            case "0":
                isRunning = false;
                break;

            default:
                Console.WriteLine("Неизвестная команда.");
                break;
        }

        if (isRunning)
        {
            Console.WriteLine();
            Console.WriteLine("Нажмите любую клавишу...");
            Console.ReadKey();
        }
    }
    static string FormatFileSize(long bytes)
    {
        string[] units = { "Б", "КБ", "МБ", "ГБ" };

        double size = bytes;
        int unitIndex = 0;

        while (size >= 1024 && unitIndex < units.Length - 1)
        {
            size /= 1024;
            unitIndex++;
        }

        return $"{size:F2} {units[unitIndex]}";
    }
}