using System.ComponentModel;
using System.Runtime.InteropServices;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>Windows 进程内网络身份验证；返回码被映射为认证失败或明确错误。</summary>
internal static partial class VulnWindowsAuthentication
{
    private const int ConnectTemporary = 0x00000004;
    private const int ResourceTypeDisk = 0x00000001;
    private const int Logon32LogonNetwork = 3;
    private const int Logon32ProviderDefault = 0;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NetResource
    {
        public int Scope;
        public int Type;
        public int DisplayType;
        public int Usage;
        [MarshalAs(UnmanagedType.LPWStr)] public string? LocalName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? RemoteName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? Comment;
        [MarshalAs(UnmanagedType.LPWStr)] public string? Provider;
    }

    [DllImport("mpr.dll", EntryPoint = "WNetAddConnection2W", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int AddConnection(ref NetResource resource, string password, string username, int flags);

    [DllImport("mpr.dll", EntryPoint = "WNetCancelConnection2W", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CancelConnection(string name, int flags, [MarshalAs(UnmanagedType.Bool)] bool force);

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string username, string domain, string password, int logonType, int logonProvider, out nint token);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);

    public static Task<VulnWindowsAuthResult> SmbAsync(string host, string username, string password, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!OperatingSystem.IsWindows()) return new VulnWindowsAuthResult(false, false, 120, "SMB Windows 身份验证仅在 Windows 上可用");
            var remote = @"\\" + host + @"\IPC$";
            var resource = new NetResource { Type = ResourceTypeDisk, RemoteName = remote };
            var code = AddConnection(ref resource, password, username, ConnectTemporary);
            if (code == 0)
            {
                _ = CancelConnection(remote, 0, true);
                return new VulnWindowsAuthResult(true, false, 0, "WNetAddConnection2 成功建立 IPC$ 会话");
            }
            var authenticationFailure = code is 5 or 1326 or 1327 or 1328 or 1331 or 1909;
            return new VulnWindowsAuthResult(false, authenticationFailure, code, WindowsError(code));
        }, cancellationToken);

    public static Task<VulnWindowsAuthResult> NetworkLogonAsync(string host, string username, string password, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!OperatingSystem.IsWindows()) return new VulnWindowsAuthResult(false, false, 120, "RDP Windows 身份验证仅在 Windows 上可用");
            var domain = host;
            var account = username;
            var slash = username.IndexOfAny(['\\', '/']);
            if (slash > 0)
            {
                domain = username[..slash];
                account = username[(slash + 1)..];
            }
            else if (username.Contains('@'))
            {
                domain = ".";
            }
            var success = LogonUser(account, domain, password, Logon32LogonNetwork, Logon32ProviderDefault, out var token);
            if (success)
            {
                if (token != nint.Zero) _ = CloseHandle(token);
                return new VulnWindowsAuthResult(true, false, 0, "LogonUser(LOGON32_LOGON_NETWORK) 验证成功；未创建交互式 RDP 会话");
            }
            var code = Marshal.GetLastWin32Error();
            var authenticationFailure = code is 1326 or 1327 or 1328 or 1331 or 1909;
            return new VulnWindowsAuthResult(false, authenticationFailure, code, WindowsError(code));
        }, cancellationToken);

    private static string WindowsError(int code) => $"Windows 错误 {code}: {new Win32Exception(code).Message}";
}

internal sealed record VulnWindowsAuthResult(bool Success, bool AuthenticationFailure, int ErrorCode, string Evidence);
