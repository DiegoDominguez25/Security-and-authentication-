using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using System.Security.Claims;
namespace MyApp.Authorization
{
    public class RoleAuthAttribute : Attribute, IAuthorizationFilter
    {
        private readonly string[] _allowedRoles;

        public RoleAuthAttribute(params string[] allowedRoles)
        {
            _allowedRoles = allowedRoles ?? throw new ArgumentNullException(nameof(allowedRoles), "Allowed roles cannot be null.");
        }

        public void OnAuthorization(AuthorizationFilterContext context)
        {
            if (!context.HttpContext.User.Identity.IsAuthenticated)
            {
                context.Result = new UnauthorizedObjectResult(new { Message = "Authentication is required." });
                return;
            }

            var userRole = context.HttpContext.User.FindFirst("role")?.Value;
            if (string.IsNullOrEmpty(userRole))
            {
                context.Result = new ObjectResult(new { Message = "User role not found" })
                {
                    StatusCode = 403
                };
                return;
            }

            if(!_allowedRoles.Contains(userRole, StringComparer.OrdinalIgnoreCase))
                context.Result = new ObjectResult(new
                {
                    Message = $"Access denied. Required roles: {string.Join(", ", _allowedRoles)}. Your role: {userRole}"
                })
                {
                    StatusCode = 403
                };
            return;
        }

        
    }

    public class AdminOnlyAttribute : RoleAuthAttribute
    {
        public AdminOnlyAttribute() : base(MyApp.Models.UserRoles.Admin) { }
    }
}
