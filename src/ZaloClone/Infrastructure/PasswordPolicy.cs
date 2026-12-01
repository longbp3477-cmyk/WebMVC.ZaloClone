using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Security.Cryptography;

namespace ZaloClone.Infrastructure;

/// <summary>
/// Đặt tại: src/ZaloClone/Infrastructure/PasswordSecurity.cs
/// Phụ trách:
/// Chính sách kiểm tra độ mạnh mật khẩu tập trung (PasswordPolicy + [StrongPassword]).
/// Sinh mật khẩu ngẫu nhiên an toàn bằng RandomNumberGenerator (PasswordGenerator).
/// </summary>
public static class PasswordPolicy
{
    public const int MinimumLength = 8;

    /// <summary>
    /// Kiểm tra mật khẩu theo chính sách bảo mật chung (tối thiểu 8 ký tự, chữ hoa, chữ thường, chữ số, ký tự đặc biệt).
    /// </summary>
    public static (bool IsValid, string? ErrorMessage) Validate(string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return (false, "Vui lòng nhập mật khẩu.");
        }

        var missing = new List<string>();

        if (password.Length < MinimumLength)
        {
            missing.Add($"tối thiểu {MinimumLength} ký tự");
        }

        if (!password.Any(char.IsUpper))
        {
            missing.Add("ít nhất 1 chữ hoa (A-Z)");
        }

        if (!password.Any(char.IsLower))
        {
            missing.Add("ít nhất 1 chữ thường (a-z)");
        }

        if (!password.Any(char.IsDigit))
        {
            missing.Add("ít nhất 1 chữ số (0-9)");
        }

        if (!password.Any(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c)))
        {
            missing.Add("ít nhất 1 ký tự đặc biệt (ví dụ: !@#$%^&*)");
        }

        if (missing.Count > 0)
        {
            return (false, $"Mật khẩu chưa đạt yêu cầu bảo mật: cần có {string.Join(", ", missing)}.");
        }

        return (true, null);
    }
}

/// <summary>
/// Attribute kiểm tra độ mạnh mật khẩu dùng chung cho RegisterViewModel, ResetPasswordViewModel, ChangePasswordViewModel.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class StrongPasswordAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        var password = value as string;
        if (string.IsNullOrEmpty(password))
        {
            // Để [Required] xử lý trường hợp bỏ trống, tránh trùng lặp thông báo lỗi
            return ValidationResult.Success;
        }

        var (isValid, errorMessage) = PasswordPolicy.Validate(password);
        return isValid
            ? ValidationResult.Success
            : new ValidationResult(errorMessage ?? "Mật khẩu chưa đạt yêu cầu bảo mật.");
    }
}

/// <summary>
/// Trình sinh mật khẩu ngẫu nhiên an toàn mật mã (Issue #9).
/// </summary>
public static class PasswordGenerator
{
    // Loại bỏ các ký tự dễ nhìn nhầm: 0, O, l, 1, I
    private const string _uppercaseChars = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string _lowercaseChars = "abcdefghijkmnopqrstuvwxyz";
    private const string _digitChars = "23456789";
    private const string _specialChars = "!@#$%^&*-_=+?";
    private const string _allAllowedChars = _uppercaseChars + _lowercaseChars + _digitChars + _specialChars;

    /// <summary>
    /// Sinh mật khẩu ngẫu nhiên an toàn bằng RandomNumberGenerator, luôn thỏa mãn PasswordPolicy.
    /// </summary>
    public static string GenerateRandomPassword(int length = 12)
    {
        if (length < PasswordPolicy.MinimumLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(length),
                $"Độ dài mật khẩu tối thiểu là {PasswordPolicy.MinimumLength} ký tự.");
        }

        var chars = new char[length];

        // Bắt buộc có đủ 4 nhóm ký tự
        chars[0] = GetRandomChar(_uppercaseChars);
        chars[1] = GetRandomChar(_lowercaseChars);
        chars[2] = GetRandomChar(_digitChars);
        chars[3] = GetRandomChar(_specialChars);

        // Điền các vị trí còn lại từ tập ký tự hợp lệ
        for (var i = 4; i < length; i++)
        {
            chars[i] = GetRandomChar(_allAllowedChars);
        }

        // Trộn ngẫu nhiên theo thuật toán Fisher-Yates dùng RandomNumberGenerator
        for (var i = chars.Length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }

    private static char GetRandomChar(string charSet)
    {
        var index = RandomNumberGenerator.GetInt32(charSet.Length);
        return charSet[index];
    }
}
