var builder = WebApplication.CreateBuilder(args);

// Регистрируем сервисы ДО Build().
builder.Services.AddControllers();
builder.Services.AddSingleton<Server.UserStore>();
builder.Services.AddSingleton<Server.PasswordHasher>();

// Собираем приложение.
var app = builder.Build();

// Настраиваем маршруты.
app.MapControllers();

app.MapGet("/", () => Results.Ok(new
{
    message = "Kursach API is running"
}));

// Запускаем сервер.
app.Run();