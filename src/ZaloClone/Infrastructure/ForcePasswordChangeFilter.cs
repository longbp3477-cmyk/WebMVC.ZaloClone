using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ZaloClone.Data;

namespace ZaloClone.Infrastructure;

/// <summary>
/// Đặt tại: src/ZaloClone/Infrastructure/ForcePasswordChangeFilter.cs
/// Phụ trách (Issue #13): Chặn người dùng có MustChangePassword == true truy cập các trang khác
/// (kể cả khi gõ trực tiếp URL như /, /Profile, /Friend/List) cho đến khi đổi mật khẩu tạm thời.
/// </summary>
public sealed class ForcePasswordChangeFilter : IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var httpContext = context.HttpContext;
        if (httpContext.User.Identity?.IsAuthenticated != true)
        {
            await next();
            return;
        }

        var controller = context.RouteData.Values["controller"]?.ToString();
        var action = context.RouteData.Values["action"]?.ToString();

        // Cho phép truy cập các action cần thiết để tránh vòng lặp chuyển hướng
        if (IsAllowedRoute(controller, action))
        {
            await next();
            return;
        }

        var userId = httpContext.User.GetUserId();
        if (userId == Guid.Empty)
        {
            await next();
            return;
        }

        var db = httpContext.RequestServices.GetRequiredService<AppDbContext>();
        var mustChange = await db.Users
            .AsNoTracking()
            .Where(u => u.Id == userId && !u.IsDeleted && !u.IsLocked)
            .Select(u => u.MustChangePassword)
            .FirstOrDefaultAsync();

        if (!mustChange)
        {
            await next();
            return;
        }

        // Gắn thông báo tiếng Việt và chuyển hướng bắt buộc về trang Đổi mật khẩu
        var tempDataFactory = httpContext.RequestServices.GetService<ITempDataDictionaryFactory>();
        if (tempDataFactory != null)
        {
            var tempData = tempDataFactory.GetTempData(httpContext);
            tempData["WarningMessage"] = "Bạn đang sử dụng mật khẩu tạm thời. Vui lòng đổi mật khẩu mới trước khi sử dụng các chức năng khác.";
        }

        context.Result = new RedirectToActionResult("ChangePassword", "Profile", null);
    }

    private static bool IsAllowedRoute(string? controller, string? action)
    {
        if (string.Equals(controller, "Profile", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(action, "ChangePassword", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(controller, "Account", StringComparison.OrdinalIgnoreCase) &&
            (string.Equals(action, "Logout", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(action, "Login", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(action, "AccessDenied", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(action, "CheckSession", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }
}
