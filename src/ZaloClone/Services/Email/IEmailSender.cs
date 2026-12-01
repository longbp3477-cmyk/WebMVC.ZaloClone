#pragma warning disable IDE0130
using System.Threading;
using System.Threading.Tasks;

namespace ZaloClone.Services;

/// <summary>
/// Phụ trách (Issue #10): Giao diện gửi Email dùng chung cho OTP, mật khẩu tạm thời và thông báo hệ thống.
/// </summary>
public interface IEmailSender
{
    /// <summary>
    /// Gửi email HTML đến địa chỉ người nhận.
    /// Trả về true nếu đã gửi qua SMTP thật; trả về false nếu SmtpHost chưa cấu hình (fallback ghi log ở Development).
    /// Đặt <paramref name="containsSensitiveSecret"/> = true khi nội dung chứa mật khẩu để không ghi mật khẩu vào log.
    /// </summary>
    Task<bool> SendEmailAsync(
        string toEmail,
        string subject,
        string htmlBody,
        bool containsSensitiveSecret = false,
        CancellationToken cancellationToken = default);
}
