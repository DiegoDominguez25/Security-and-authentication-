using MyApp.Models;

namespace MyApp.Services
{
    public interface IJwtService
    {
        string GenerateJwtToken(User user);
        bool ValidateJwtToken(string token, out int userId);
        string RefreshJwtToken(string token);
    }
}
