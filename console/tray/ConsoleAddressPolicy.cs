using System.Net;

namespace EdrTray;

internal static class ConsoleAddressPolicy
{
    public static Uri CreateBaseAddress(string address)
    {
        if (!Uri.TryCreate(address.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            (uri.Scheme == Uri.UriSchemeHttp && !IsLoopbackHost(uri.DnsSafeHost)))
        {
            throw new ArgumentException(
                "请输入有效的 HTTPS 地址，或指向 localhost / 回环 IP 的 HTTP 地址。",
                nameof(address));
        }

        return new UriBuilder(uri)
        {
            Query = string.Empty,
            Fragment = string.Empty,
            Path = uri.AbsolutePath.TrimEnd('/') + "/"
        }.Uri;
    }

    private static bool IsLoopbackHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address);
    }
}
