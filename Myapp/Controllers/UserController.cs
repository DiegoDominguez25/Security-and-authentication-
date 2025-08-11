using Microsoft.AspNetCore.Mvc;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using MyApp.Authorization;
using MyApp.Models;
using MyApp.Repositories;
using MyApp.Services;
using MySql.Data.MySqlClient;

namespace MyApp.Controllers
{
        [ApiController]
        [Route("[controller]")] 
        public class FormController : ControllerBase 
        {
            private readonly UserRepository _userRepository;
            private readonly IJwtService _jwtService;

            public FormController(IConfiguration configuration, IJwtService jwtService)
            {
                _userRepository = new UserRepository(configuration);
                _jwtService = jwtService;
            }

            [HttpGet("healthcheck")] 
            public IActionResult HealthCheck()
            {
                try
                {
                    _userRepository.TestConnection(); 
                    return Ok(new { Status = "Database Connected", Message = "Successfully connected to the database." });
                }
                catch (InvalidOperationException ex)
                {
                    Console.WriteLine($"Health Check Failed: {ex.Message}");
                    return StatusCode(500, new { Status = "Database Connection Failed", Message = ex.Message });
                }
                catch (MySqlException ex) // Catch specific MySQL exceptions
                {
                    Console.WriteLine($"MySQL Exception during Health Check: {ex.Message}");
                    return StatusCode(500, new { Status = "Database Connection Failed", Message = $"MySQL Error: {ex.Message}" });
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"An unexpected error occurred during Health Check: {ex.Message}");
                    return StatusCode(500, new { Status = "Unknown Error", Message = $"An unexpected error occurred: {ex.Message}" });
                }
            }

            [HttpPost("login")] 
            public IActionResult Submit([FromBody] LoginRequest loginRequest)
            {
                if (string.IsNullOrWhiteSpace(loginRequest.Username))
                {
                    ModelState.AddModelError("username", "Username is required.");
                }

                if (ContainsHarmfulSqlCharacters(loginRequest.Username))
                {
                    ModelState.AddModelError("general", "Input contains potentially harmful characters.");
                }

                if (!ModelState.IsValid)
                {
                    return BadRequest(ModelState);
                }

                try
                {
                    User user = _userRepository.ValidateUserCredentials(loginRequest.Username, loginRequest.Password);

                    if (user != null)
                    {
                        string token = _jwtService.GenerateJwtToken(user);
                        DateTime expirationTime = DateTime.UtcNow.AddMinutes(60);

                        return Ok(new LoginResponse
                        {
                            Success = true,
                            Message = "Login successful",
                            UserId = user.UserID,
                            Username = user.Username,
                            Token = token,
                            TokenExpiration = expirationTime
                        });
                    }
                    else
                    {
                        return Unauthorized(new LoginResponse
                        {
                            Success = false,
                            Message = "Invalid username or password"
                        });
                    }
                    
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Database error: {ex.Message}");
                    return StatusCode(500, new { Message = "An internal server error occurred.", Details = ex.Message });
                }
            }

            [HttpPost("register")]
            public IActionResult Register([FromBody] RegisterRequest registerRequest)
            {
                if (string.IsNullOrWhiteSpace(registerRequest.Username))
                {
                    ModelState.AddModelError("username", "Username is required.");
                }

                if (string.IsNullOrWhiteSpace(registerRequest.Email))
                {
                    ModelState.AddModelError("email", "Email is required.");
                }

                if (string.IsNullOrWhiteSpace(registerRequest.Password))
                {
                    ModelState.AddModelError("password", "Password is required.");
                }

                if (!IsValidPassword(registerRequest.Password))
                {
                    ModelState.AddModelError("password",
                        "Password must be at least 8 characters long and contain at least one uppercase letter, one lowercase letter, one digit, and one special character.");
                }

                if (ContainsHarmfulSqlCharacters(registerRequest.Username) ||
                    ContainsHarmfulSqlCharacters(registerRequest.Email))
                {
                    ModelState.AddModelError("general", "Input contains potentially harmful characters.");
                }

                if (!IsValidEmail(registerRequest.Email))
                {
                    ModelState.AddModelError("email", "Invalid email format.");
                }

                if (!ModelState.IsValid)
                {
                    return BadRequest(ModelState);
                }

                try
                {
                    if (_userRepository.UsernameExists(registerRequest.Username))
                    {
                        return BadRequest(new { Message = "Username already exists." });
                    }

                    if (_userRepository.EmailExists(registerRequest.Email))
                    {
                        return BadRequest(new { Message = "Email already exists." });
                    }

                    int newUserId = _userRepository.RegisterUser(registerRequest.Username, registerRequest.Email,
                        registerRequest.Password, registerRequest.Role);
                    var newUser = new User
                    {
                        UserID = newUserId,
                        Username = registerRequest.Username,
                        Email = registerRequest.Email,
                        Role = registerRequest.Role ?? UserRoles.User
                    };

                    string token = _jwtService.GenerateJwtToken(newUser);
                    DateTime expirationTime = DateTime.UtcNow.AddMinutes(60);

                    return Ok(new
                    {
                        Message = "User registered successfully!",
                        UserId = newUserId,
                        Username = registerRequest.Username,
                        Email = registerRequest.Email,
                        Role = registerRequest.Role,
                        Token = token,
                        TokenExpiration = expirationTime
                    });
                }
                catch (Exception ex) 
                {
                    Console.WriteLine($"Registration error: {ex.Message}");
                    return StatusCode(500, new { Message = "An internal server error has occurred." });
                }
            }


            [HttpPost("refresh-token")]
            public IActionResult RefreshToken([FromBody] TokenRefreshRequest refreshRequest)
            {
                if (string.IsNullOrWhiteSpace(refreshRequest.Token))
                {
                    return BadRequest(new { Message = "Token is required." });
                }
                try
                {
                    string newToken = _jwtService.RefreshJwtToken(refreshRequest.Token);
                    DateTime expirationTime = DateTime.UtcNow.AddMinutes(60);

                    return Ok(new TokenRefreshResponse
                    {
                        Success = true,
                        Message = "Token refreshed successfully.",
                        Token = newToken,
                        TokenExpiration = expirationTime
                    });
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Token refresh error: {ex.Message}");
                    return Unauthorized(new TokenRefreshResponse
                    {
                        Success = false,
                        Message = "Invalid or expired token.",
                    });
                }
            }

        [HttpGet("search")]
        [AdminOnly]
        [Authorize]
            public IActionResult Search([FromQuery] string query)
            {
                if (string.IsNullOrWhiteSpace(query))
                {
                    return BadRequest(new { Message = "Search query cannot be empty." });
                }
                try
                {
                    List<User> matchingUsers = _userRepository.SearchUsers(query); 

                    return Ok(matchingUsers);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Database error during search: {ex.Message}");
                    return StatusCode(500, new { Message = "An internal server error occurred during search.", Details = ex.Message });
                }
            }

            private bool ContainsHarmfulSqlCharacters(string input)
            {
                if (string.IsNullOrEmpty(input))
                {
                    return false;
                }
                return Regex.IsMatch(input, @"[;'""<>]|(--)|(/\*)|(\b(OR|AND)\b)", RegexOptions.IgnoreCase);
            }

            private bool IsValidEmail(string email)
            {
                if (string.IsNullOrWhiteSpace(email))
                {
                    return false;
                }
                try
                {
                    var addr = new System.Net.Mail.MailAddress(email);
                    return addr.Address == email;
                }
                catch
                {
                    return false;
                }
            }
            private bool IsValidPassword(string password)
            {
                if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
                {
                    return false;
                }

                bool hasUpper = Regex.IsMatch(password, @"[A-Z]");
                bool hasLower = Regex.IsMatch(password, @"[a-z]");
                bool hasDigit = Regex.IsMatch(password, @"\d");
                bool hasSpecial = Regex.IsMatch(password, @"[!@#$%^&*()_+=\[{\]};:<>|./?,-]");

                return hasUpper && hasLower && hasDigit && hasSpecial;
            }
    }
}
