# Kursach

#  Вариант 19 - MacGuffin + RC6

## Степанов Д.И. М8О-312БВ-24

### Сборка проекта

dotnet build Crypto/Kursach.Crypto.csproj
dotnet build Kursach.csproj
dotnet build Client/Kursach.Client.csproj

### Запуск сервера

dotnet run --project Kursach.csproj

dotnet run --project Kursach.csproj -- --urls "http://localhost:5000"

### Запуск клиента

dotnet run --project Client/Kursach.Client.csproj

### База данных

Для применения миграций:

dotnet ef database update --project Kursach.csproj
