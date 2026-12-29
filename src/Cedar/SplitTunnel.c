// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module
//
// SplitTunnel.c
// Cross-platform configuration persistence, CIDR parser/aggregator,
// domain rule normalizer/matcher, and GeoIP zone loader.

#include "SplitTunnel.h"

#include "Mayaqua/FileIO.h"
#include "Mayaqua/Internat.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef OS_WIN32
#include <windows.h>
#include <shlobj.h>
#endif

static bool StIsSpaceChar(char c)
{
	return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static void StTrimInPlace(char *s)
{
	UINT len, start, end;
	if (s == NULL)
	{
		return;
	}
	len = StrLen(s);
	start = 0;
	while (start < len && StIsSpaceChar(s[start]))
	{
		start++;
	}
	end = len;
	while (end > start && StIsSpaceChar(s[end - 1]))
	{
		end--;
	}
	if (start > 0)
	{
		memmove(s, s + start, end - start);
	}
	s[end - start] = '\0';
}

static void StToLowerInPlace(char *s)
{
	UINT i;
	if (s == NULL)
	{
		return;
	}
	for (i = 0; s[i] != '\0'; i++)
	{
		if (s[i] >= 'A' && s[i] <= 'Z')
		{
			s[i] = (char)(s[i] + ('a' - 'A'));
		}
	}
}

static bool StIsCommentOrEmpty(const char *s)
{
	if (s == NULL || s[0] == '\0')
	{
		return true;
	}
	if (s[0] == '#' || s[0] == ';')
	{
		return true;
	}
	if (s[0] == '/' && s[1] == '/')
	{
		return true;
	}
	return false;
}

static void StStripInlineComment(char *s)
{
	UINT i;
	if (s == NULL)
	{
		return;
	}
	for (i = 0; s[i] != '\0'; i++)
	{
		if (s[i] == '#' || s[i] == ';' || (s[i] == '/' && s[i + 1] == '/'))
		{
			s[i] = '\0';
			break;
		}
	}
	StTrimInPlace(s);
}

static void StAppendUniqueStr(LIST *list, const char *str)
{
	UINT i;
	if (list == NULL || str == NULL || str[0] == '\0')
	{
		return;
	}
	for (i = 0; i < LIST_NUM(list); i++)
	{
		char *existing = (char *)LIST_DATA(list, i);
		if (existing != NULL && StrCmpi(existing, (char *)str) == 0)
		{
			return;
		}
	}
	Add(list, CopyStr((char *)str));
}

void SplitTunnelFreeStringList(LIST *list)
{
	UINT i;
	if (list == NULL)
	{
		return;
	}
	for (i = 0; i < LIST_NUM(list); i++)
	{
		Free(LIST_DATA(list, i));
	}
	ReleaseList(list);
}

SPLIT_TUNNEL_CONFIG *SplitTunnelNewConfig(void)
{
	SPLIT_TUNNEL_CONFIG *cfg = ZeroMalloc(sizeof(SPLIT_TUNNEL_CONFIG));
	cfg->Enabled = false;
	cfg->Mode = SPLIT_TUNNEL_MODE_EXCLUDE;
	cfg->EnableDnsProxy = true;
	cfg->ResolveDomainsOnConnect = true;
	cfg->IncludeIPv6 = false;
	StrCpy(cfg->GeoIpUrlTemplate, sizeof(cfg->GeoIpUrlTemplate), SPLIT_TUNNEL_DEFAULT_GEOIP_URL);
	ClearStr(cfg->GeoIpCountries, sizeof(cfg->GeoIpCountries));
	cfg->Domains = NewList(NULL);
	cfg->IpLines = NewList(NULL);
	return cfg;
}

void SplitTunnelFreeConfig(SPLIT_TUNNEL_CONFIG *cfg)
{
	if (cfg == NULL)
	{
		return;
	}
	SplitTunnelFreeStringList(cfg->Domains);
	SplitTunnelFreeStringList(cfg->IpLines);
	Free(cfg);
}

void SplitTunnelNormalizeDomainLine(const char *src, char *dst, UINT dst_size)
{
	char tmp[SPLIT_TUNNEL_MAX_DOMAIN_LEN * 2];
	char *p, *slash, *colon;
	UINT len;

	if (dst == NULL || dst_size == 0)
	{
		return;
	}
	dst[0] = '\0';
	if (src == NULL)
	{
		return;
	}

	StrCpy(tmp, sizeof(tmp), (char *)src);
	StTrimInPlace(tmp);
	StStripInlineComment(tmp);
	if (StIsCommentOrEmpty(tmp))
	{
		return;
	}

	// Support "domain:" / "full:" prefixes used by some rule lists
	if (StartWith(tmp, "domain:"))
	{
		char body[SPLIT_TUNNEL_MAX_DOMAIN_LEN * 2];
		StrCpy(body, sizeof(body), tmp + 7);
		Format(tmp, sizeof(tmp), "*.%s", body);
	}
	else if (StartWith(tmp, "full:"))
	{
		memmove(tmp, tmp + 5, StrLen(tmp + 5) + 1);
	}

	StToLowerInPlace(tmp);

	// Strip scheme (http:// or https://)
	p = strstr(tmp, "://");
	if (p != NULL)
	{
		memmove(tmp, p + 3, StrLen(p + 3) + 1);
	}

	// Strip path/query/fragment
	slash = strchr(tmp, '/');
	if (slash != NULL)
	{
		*slash = '\0';
	}
	slash = strchr(tmp, '?');
	if (slash != NULL)
	{
		*slash = '\0';
	}

	// Strip port
	colon = strchr(tmp, ':');
	if (colon != NULL)
	{
		*colon = '\0';
	}

	StTrimInPlace(tmp);

	// Strip trailing dots
	len = StrLen(tmp);
	while (len > 0 && tmp[len - 1] == '.')
	{
		tmp[--len] = '\0';
	}

	// Normalize ".example.com" -> "*.example.com"
	if (tmp[0] == '.' && tmp[1] != '\0')
	{
		char body[SPLIT_TUNNEL_MAX_DOMAIN_LEN * 2];
		StrCpy(body, sizeof(body), tmp + 1);
		Format(tmp, sizeof(tmp), "*.%s", body);
	}

	// Basic validity check: no spaces, at least one character
	if (tmp[0] == '\0' || strchr(tmp, ' ') != NULL || strchr(tmp, '\t') != NULL)
	{
		return;
	}

	StrCpy(dst, dst_size, tmp);
}

void SplitTunnelNormalizeCountryCode(const char *src, char *dst, UINT dst_size)
{
	UINT i, j = 0;
	if (dst == NULL || dst_size == 0)
	{
		return;
	}
	dst[0] = '\0';
	if (src == NULL)
	{
		return;
	}
	for (i = 0; src[i] != '\0' && j + 1 < dst_size && j < 4; i++)
	{
		char c = src[i];
		if (c >= 'A' && c <= 'Z')
		{
			dst[j++] = (char)(c + ('a' - 'A'));
		}
		else if (c >= 'a' && c <= 'z')
		{
			dst[j++] = c;
		}
	}
	dst[j] = '\0';
	if (j != 2)
	{
		// Only accept standard 2-letter ISO country codes (e.g. ir, de, us, cn, ru)
		dst[0] = '\0';
	}
}

LIST *SplitTunnelParseCountryCodes(const char *csv)
{
	LIST *list = NewList(NULL);
	char buf[SPLIT_TUNNEL_MAX_COUNTRIES_LEN];
	char *p;
	char token[32];
	UINT ti = 0;

	if (csv == NULL || csv[0] == '\0')
	{
		return list;
	}

	StrCpy(buf, sizeof(buf), (char *)csv);
	p = buf;
	for (;;)
	{
		char c = *p;
		if (c == ',' || c == ';' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\0')
		{
			if (ti > 0)
			{
				char cc[8];
				token[ti] = '\0';
				SplitTunnelNormalizeCountryCode(token, cc, sizeof(cc));
				if (cc[0] != '\0')
				{
					StAppendUniqueStr(list, cc);
				}
				ti = 0;
			}
			if (c == '\0')
			{
				break;
			}
		}
		else if (ti + 1 < sizeof(token))
		{
			token[ti++] = c;
		}
		p++;
	}

	return list;
}

bool SplitTunnelGetBaseDirW(wchar_t *dst, UINT dst_size)
{
	if (dst == NULL || dst_size == 0)
	{
		return false;
	}
	dst[0] = L'\0';

#ifdef OS_WIN32
	{
		wchar_t appdata[MAX_PATH];
		Zero(appdata, sizeof(appdata));
		if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, appdata)))
		{
			UniFormat(dst, dst_size, L"%s\\SoftEtherVPN", appdata);
			CreateDirectoryW(dst, NULL);
			return true;
		}
	}
	{
		wchar_t exe_dir[MAX_PATH];
		Zero(exe_dir, sizeof(exe_dir));
		GetExeDirW(exe_dir, sizeof(exe_dir));
		UniFormat(dst, dst_size, L"%s\\split_tunnel", exe_dir);
		CreateDirectoryW(dst, NULL);
		return true;
	}
#else
	UniStrCpy(dst, dst_size, L"/etc/softether-split-tunnel");
	return true;
#endif
}

bool SplitTunnelGetConfigPathW(wchar_t *dst, UINT dst_size)
{
	wchar_t dir[SPLIT_TUNNEL_MAX_PATH_LEN];
	if (dst == NULL || dst_size == 0)
	{
		return false;
	}
	if (!SplitTunnelGetBaseDirW(dir, sizeof(dir)))
	{
		return false;
	}
#ifdef OS_WIN32
	UniFormat(dst, dst_size, L"%s\\split_tunnel.ini", dir);
#else
	UniFormat(dst, dst_size, L"%s/split_tunnel.ini", dir);
#endif
	return true;
}

bool SplitTunnelGetGeoIpDirW(wchar_t *dst, UINT dst_size)
{
	wchar_t dir[SPLIT_TUNNEL_MAX_PATH_LEN];
	if (dst == NULL || dst_size == 0)
	{
		return false;
	}
	if (!SplitTunnelGetBaseDirW(dir, sizeof(dir)))
	{
		return false;
	}
#ifdef OS_WIN32
	UniFormat(dst, dst_size, L"%s\\geoip", dir);
	CreateDirectoryW(dst, NULL);
#else
	UniFormat(dst, dst_size, L"%s/geoip", dir);
#endif
	return true;
}

bool SplitTunnelGetGeoIpFilePathW(const char *country_code, wchar_t *dst, UINT dst_size)
{
	char cc[8];
	wchar_t dir[SPLIT_TUNNEL_MAX_PATH_LEN];
	if (dst == NULL || dst_size == 0)
	{
		return false;
	}
	dst[0] = L'\0';
	SplitTunnelNormalizeCountryCode(country_code, cc, sizeof(cc));
	if (cc[0] == '\0')
	{
		return false;
	}
	if (!SplitTunnelGetGeoIpDirW(dir, sizeof(dir)))
	{
		return false;
	}
#ifdef OS_WIN32
	UniFormat(dst, dst_size, L"%s\\%S.zone", dir, cc);
#else
	UniFormat(dst, dst_size, L"%s/%S.zone", dir, cc);
#endif
	return true;
}

static bool StReadNextLine(BUF *b, char *out, UINT out_size)
{
	UINT pos = 0;
	UCHAR c;
	if (b == NULL || out == NULL || out_size == 0)
	{
		return false;
	}
	if (b->Current >= b->Size)
	{
		return false;
	}
	while (b->Current < b->Size)
	{
		if (ReadBuf(b, &c, 1) != 1)
		{
			break;
		}
		if (c == '\n')
		{
			break;
		}
		if (c == '\r')
		{
			continue;
		}
		if (pos + 1 < out_size)
		{
			out[pos++] = (char)c;
		}
	}
	out[pos] = '\0';
	return true;
}

bool SplitTunnelLoadConfig(SPLIT_TUNNEL_CONFIG *cfg)
{
	wchar_t path[SPLIT_TUNNEL_MAX_PATH_LEN];
	BUF *b;
	char line[1024];
	UINT section = 0; // 0=general, 1=domains, 2=ips
	bool first_line = true;

	if (cfg == NULL)
	{
		return false;
	}

	// Reset lists and defaults
	SplitTunnelFreeStringList(cfg->Domains);
	SplitTunnelFreeStringList(cfg->IpLines);
	cfg->Domains = NewList(NULL);
	cfg->IpLines = NewList(NULL);
	cfg->Enabled = false;
	cfg->Mode = SPLIT_TUNNEL_MODE_EXCLUDE;
	cfg->EnableDnsProxy = true;
	cfg->ResolveDomainsOnConnect = true;
	cfg->IncludeIPv6 = false;
	StrCpy(cfg->GeoIpUrlTemplate, sizeof(cfg->GeoIpUrlTemplate), SPLIT_TUNNEL_DEFAULT_GEOIP_URL);
	ClearStr(cfg->GeoIpCountries, sizeof(cfg->GeoIpCountries));

	if (!SplitTunnelGetConfigPathW(path, sizeof(path)))
	{
		return false;
	}

	b = ReadDumpW(path);
	if (b == NULL)
	{
		return false;
	}

	while (StReadNextLine(b, line, sizeof(line)))
	{
		char *p = line;
		// Skip UTF-8 BOM on first line
		if (first_line)
		{
			first_line = false;
			if ((UCHAR)p[0] == 0xEF && (UCHAR)p[1] == 0xBB && (UCHAR)p[2] == 0xBF)
			{
				p += 3;
			}
		}

		StTrimInPlace(p);
		if (StIsCommentOrEmpty(p))
		{
			continue;
		}

		if (p[0] == '[')
		{
			if (StrCmpi(p, "[general]") == 0)
			{
				section = 0;
			}
			else if (StrCmpi(p, "[domains]") == 0)
			{
				section = 1;
			}
			else if (StrCmpi(p, "[ips]") == 0)
			{
				section = 2;
			}
			continue;
		}

		if (section == 0)
		{
			char *eq = strchr(p, '=');
			if (eq != NULL)
			{
				char key[128];
				char val[1024];
				*eq = '\0';
				StrCpy(key, sizeof(key), p);
				StrCpy(val, sizeof(val), eq + 1);
				StTrimInPlace(key);
				StTrimInPlace(val);

				if (StrCmpi(key, "enabled") == 0)
				{
					cfg->Enabled = (ToInt(val) != 0);
				}
				else if (StrCmpi(key, "mode") == 0)
				{
					if (StrCmpi(val, "include") == 0 || ToInt(val) == SPLIT_TUNNEL_MODE_INCLUDE)
					{
						cfg->Mode = SPLIT_TUNNEL_MODE_INCLUDE;
					}
					else
					{
						cfg->Mode = SPLIT_TUNNEL_MODE_EXCLUDE;
					}
				}
				else if (StrCmpi(key, "enable_dns_proxy") == 0)
				{
					cfg->EnableDnsProxy = (ToInt(val) != 0);
				}
				else if (StrCmpi(key, "resolve_domains_on_connect") == 0)
				{
					cfg->ResolveDomainsOnConnect = (ToInt(val) != 0);
				}
				else if (StrCmpi(key, "include_ipv6") == 0)
				{
					cfg->IncludeIPv6 = (ToInt(val) != 0);
				}
				else if (StrCmpi(key, "geoip_url") == 0 && val[0] != '\0')
				{
					StrCpy(cfg->GeoIpUrlTemplate, sizeof(cfg->GeoIpUrlTemplate), val);
				}
				else if (StrCmpi(key, "geoip_countries") == 0)
				{
					StrCpy(cfg->GeoIpCountries, sizeof(cfg->GeoIpCountries), val);
				}
			}
		}
		else if (section == 1)
		{
			char norm[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
			SplitTunnelNormalizeDomainLine(p, norm, sizeof(norm));
			if (norm[0] != '\0')
			{
				StAppendUniqueStr(cfg->Domains, norm);
			}
		}
		else if (section == 2)
		{
			StStripInlineComment(p);
			if (p[0] != '\0')
			{
				StAppendUniqueStr(cfg->IpLines, p);
			}
		}
	}

	FreeBuf(b);
	return true;
}

bool SplitTunnelSaveConfig(const SPLIT_TUNNEL_CONFIG *cfg)
{
	wchar_t path[SPLIT_TUNNEL_MAX_PATH_LEN];
	BUF *b;
	char line[1024];
	UINT i;
	bool ret;

	if (cfg == NULL)
	{
		return false;
	}
	if (!SplitTunnelGetConfigPathW(path, sizeof(path)))
	{
		return false;
	}

	b = NewBuf();
	Format(line, sizeof(line),
		"[general]\r\n"
		"enabled=%u\r\n"
		"mode=%s\r\n"
		"enable_dns_proxy=%u\r\n"
		"resolve_domains_on_connect=%u\r\n"
		"include_ipv6=%u\r\n"
		"geoip_url=%s\r\n"
		"geoip_countries=%s\r\n"
		"\r\n[domains]\r\n",
		cfg->Enabled ? 1 : 0,
		(cfg->Mode == SPLIT_TUNNEL_MODE_INCLUDE) ? "include" : "exclude",
		cfg->EnableDnsProxy ? 1 : 0,
		cfg->ResolveDomainsOnConnect ? 1 : 0,
		cfg->IncludeIPv6 ? 1 : 0,
		(cfg->GeoIpUrlTemplate[0] != '\0') ? cfg->GeoIpUrlTemplate : SPLIT_TUNNEL_DEFAULT_GEOIP_URL,
		cfg->GeoIpCountries);
	WriteBuf(b, line, StrLen(line));

	if (cfg->Domains != NULL)
	{
		for (i = 0; i < LIST_NUM(cfg->Domains); i++)
		{
			char *d = (char *)LIST_DATA(cfg->Domains, i);
			char norm[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
			SplitTunnelNormalizeDomainLine(d, norm, sizeof(norm));
			if (norm[0] != '\0')
			{
				Format(line, sizeof(line), "%s\r\n", norm);
				WriteBuf(b, line, StrLen(line));
			}
		}
	}

	WriteBuf(b, "\r\n[ips]\r\n", 9);

	if (cfg->IpLines != NULL)
	{
		for (i = 0; i < LIST_NUM(cfg->IpLines); i++)
		{
			char *ip_line = (char *)LIST_DATA(cfg->IpLines, i);
			if (ip_line != NULL)
			{
				StrCpy(line, sizeof(line), ip_line);
				StTrimInPlace(line);
				StStripInlineComment(line);
				if (line[0] != '\0')
				{
					UINT l = StrLen(line);
					if (l + 2 < sizeof(line))
					{
						line[l] = '\r';
						line[l + 1] = '\n';
						line[l + 2] = '\0';
						WriteBuf(b, line, l + 2);
					}
				}
			}
		}
	}

	ret = DumpBufW(b, path);
	FreeBuf(b);
	return ret;
}

void SplitTunnelUintToIp4(UINT host_ip, IP *out)
{
	if (out == NULL)
	{
		return;
	}
	SetIP(out,
		(UCHAR)((host_ip >> 24) & 0xFF),
		(UCHAR)((host_ip >> 16) & 0xFF),
		(UCHAR)((host_ip >> 8) & 0xFF),
		(UCHAR)(host_ip & 0xFF));
}

void SplitTunnelPrefixToMask4(UCHAR prefix, IP *out)
{
	UINT mask = 0;
	if (out == NULL)
	{
		return;
	}
	if (prefix >= 32)
	{
		mask = 0xFFFFFFFFU;
	}
	else if (prefix > 0)
	{
		mask = 0xFFFFFFFFU << (32 - prefix);
	}
	SplitTunnelUintToIp4(mask, out);
}

void SplitTunnelPrefixToMask6(UCHAR prefix, IP *out)
{
	IPV6_ADDR mask;
	UINT i;
	if (out == NULL)
	{
		return;
	}
	Zero(&mask, sizeof(mask));
	for (i = 0; i < 16; i++)
	{
		UINT bit_start = i * 8;
		if (bit_start + 8 <= prefix)
		{
			mask.Value[i] = 0xFF;
		}
		else if (bit_start < prefix)
		{
			mask.Value[i] = (UCHAR)(0xFFU << (8 - (prefix - bit_start)));
		}
		else
		{
			mask.Value[i] = 0;
		}
	}
	IPv6AddrToIP(out, &mask);
}

static bool StParseIPv4Host(const char *str, UINT *out_host)
{
	UINT parts[4];
	UINT i = 0;
	const char *p = str;

	if (str == NULL || out_host == NULL)
	{
		return false;
	}

	while (i < 4)
	{
		UINT val = 0;
		UINT digits = 0;
		while (*p >= '0' && *p <= '9')
		{
			val = val * 10 + (UINT)(*p - '0');
			if (val > 255)
			{
				return false;
			}
			digits++;
			p++;
		}
		if (digits == 0)
		{
			return false;
		}
		parts[i++] = val;
		if (i < 4)
		{
			if (*p != '.')
			{
				return false;
			}
			p++;
		}
	}
	if (*p != '\0')
	{
		return false;
	}
	*out_host = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
	return true;
}

bool SplitTunnelParseCidr4(const char *line, SPLIT_TUNNEL_CIDR4 *out)
{
	char tmp[128];
	char *slash;
	UINT ip_host = 0;
	UINT prefix = 32;
	UINT mask;

	if (line == NULL || out == NULL)
	{
		return false;
	}
	StrCpy(tmp, sizeof(tmp), (char *)line);
	StTrimInPlace(tmp);
	StStripInlineComment(tmp);
	if (StIsCommentOrEmpty(tmp))
	{
		return false;
	}

	slash = strchr(tmp, '/');
	if (slash != NULL)
	{
		const char *ps = slash + 1;
		*slash = '\0';
		StTrimInPlace(tmp);
		if (ps[0] == '\0')
		{
			return false;
		}
		if (strchr(ps, '.') != NULL)
		{
			// Support dotted-decimal mask (e.g. 10.0.0.0/255.0.0.0)
			UINT mask_host = 0;
			UINT p = 0;
			UINT bit = 0x80000000U;
			if (!StParseIPv4Host(ps, &mask_host))
			{
				return false;
			}
			while (bit != 0 && (mask_host & bit) != 0)
			{
				p++;
				bit >>= 1;
			}
			prefix = p;
		}
		else
		{
			UINT k;
			prefix = 0;
			for (k = 0; ps[k] != '\0'; k++)
			{
				if (ps[k] < '0' || ps[k] > '9')
				{
					return false;
				}
				prefix = prefix * 10 + (UINT)(ps[k] - '0');
			}
			if (prefix > 32)
			{
				return false;
			}
		}
	}

	if (!StParseIPv4Host(tmp, &ip_host))
	{
		return false;
	}

	// Refuse 0.0.0.0/0 so user cannot accidentally nuke the default route rule table
	if (prefix == 0)
	{
		return false;
	}

	mask = (prefix >= 32) ? 0xFFFFFFFFU : (0xFFFFFFFFU << (32 - prefix));
	out->Network = ip_host & mask;
	out->Prefix = (UCHAR)prefix;
	return true;
}

bool SplitTunnelParseCidr6(const char *line, SPLIT_TUNNEL_CIDR6 *out)
{
	char tmp[128];
	char *slash;
	UINT prefix = 128;
	IPV6_ADDR addr;

	if (line == NULL || out == NULL)
	{
		return false;
	}
	StrCpy(tmp, sizeof(tmp), (char *)line);
	StTrimInPlace(tmp);
	StStripInlineComment(tmp);
	if (StIsCommentOrEmpty(tmp) || strchr(tmp, ':') == NULL)
	{
		return false;
	}

	slash = strchr(tmp, '/');
	if (slash != NULL)
	{
		UINT k;
		const char *ps = slash + 1;
		*slash = '\0';
		StTrimInPlace(tmp);
		if (ps[0] == '\0')
		{
			return false;
		}
		prefix = 0;
		for (k = 0; ps[k] != '\0'; k++)
		{
			if (ps[k] < '0' || ps[k] > '9')
			{
				return false;
			}
			prefix = prefix * 10 + (UINT)(ps[k] - '0');
		}
		if (prefix > 128 || prefix == 0)
		{
			return false;
		}
	}

	if (!StrToIP6Addr(&addr, tmp))
	{
		return false;
	}

	// Zero host bits
	{
		UINT i;
		for (i = 0; i < 16; i++)
		{
			UINT bit_start = i * 8;
			if (bit_start >= prefix)
			{
				addr.Value[i] = 0;
			}
			else if (bit_start + 8 > prefix)
			{
				UCHAR mask = (UCHAR)(0xFFU << (8 - (prefix - bit_start)));
				addr.Value[i] &= mask;
			}
		}
	}

	Copy(&out->Network, &addr, sizeof(IPV6_ADDR));
	out->Prefix = (UCHAR)prefix;
	return true;
}

static int StCompareRanges4(const void *a, const void *b)
{
	const SPLIT_TUNNEL_RANGE4 *ra = (const SPLIT_TUNNEL_RANGE4 *)a;
	const SPLIT_TUNNEL_RANGE4 *rb = (const SPLIT_TUNNEL_RANGE4 *)b;
	if (ra->Start < rb->Start)
	{
		return -1;
	}
	if (ra->Start > rb->Start)
	{
		return 1;
	}
	if (ra->End < rb->End)
	{
		return -1;
	}
	if (ra->End > rb->End)
	{
		return 1;
	}
	return 0;
}

// Merge overlapping/adjacent IPv4 intervals and decompose into minimal CIDR blocks
UINT SplitTunnelAggregateRanges4(SPLIT_TUNNEL_RANGE4 *ranges, UINT count, SPLIT_TUNNEL_CIDR4 **out_cidrs)
{
	UINT i, merged_count;
	UINT cap = 64, out_count = 0;
	SPLIT_TUNNEL_CIDR4 *cidrs;

	if (out_cidrs == NULL)
	{
		return 0;
	}
	*out_cidrs = NULL;

	if (ranges == NULL || count == 0)
	{
		return 0;
	}

	qsort(ranges, count, sizeof(SPLIT_TUNNEL_RANGE4), StCompareRanges4);

	// Merge overlapping or directly adjacent intervals
	merged_count = 0;
	for (i = 0; i < count; i++)
	{
		if (merged_count == 0)
		{
			ranges[merged_count++] = ranges[i];
		}
		else
		{
			SPLIT_TUNNEL_RANGE4 *prev = &ranges[merged_count - 1];
			if (prev->End == 0xFFFFFFFFU || ranges[i].Start <= prev->End + 1)
			{
				if (ranges[i].End > prev->End)
				{
					prev->End = ranges[i].End;
				}
			}
			else
			{
				ranges[merged_count++] = ranges[i];
			}
		}
	}

	if (merged_count > cap)
	{
		cap = merged_count * 2;
	}
	cidrs = Malloc(sizeof(SPLIT_TUNNEL_CIDR4) * cap);

	// Convert each merged [start, end] range into maximal aligned CIDR blocks
	for (i = 0; i < merged_count; i++)
	{
		UINT64 cur = ranges[i].Start;
		UINT64 end = ranges[i].End;
		while (cur <= end)
		{
			UINT prefix = 32;
			UINT64 block_size = 1;
			while (prefix > 0)
			{
				UINT64 next_size = block_size << 1;
				if ((cur & (next_size - 1)) != 0)
				{
					break;
				}
				if (cur + next_size - 1 > end)
				{
					break;
				}
				block_size = next_size;
				prefix--;
			}
			if (prefix == 0)
			{
				// Never emit 0.0.0.0/0
				prefix = 1;
				block_size = (1ULL << 31);
			}
			if (out_count >= cap)
			{
				cap *= 2;
				cidrs = ReAlloc(cidrs, sizeof(SPLIT_TUNNEL_CIDR4) * cap);
			}
			cidrs[out_count].Network = (UINT)cur;
			cidrs[out_count].Prefix = (UCHAR)prefix;
			out_count++;
			cur += block_size;
		}
	}

	*out_cidrs = cidrs;
	return out_count;
}

static void StPushRange4(SPLIT_TUNNEL_RANGE4 **arr, UINT *count, UINT *cap, const SPLIT_TUNNEL_CIDR4 *c)
{
	UINT mask = (c->Prefix >= 32) ? 0xFFFFFFFFU : (0xFFFFFFFFU << (32 - c->Prefix));
	UINT start = c->Network & mask;
	UINT end = start | (~mask);
	if (*count >= *cap)
	{
		UINT new_cap = (*cap == 0) ? 256 : (*cap * 2);
		*arr = ReAlloc(*arr, sizeof(SPLIT_TUNNEL_RANGE4) * new_cap);
		*cap = new_cap;
	}
	(*arr)[*count].Start = start;
	(*arr)[*count].End = end;
	(*count)++;
}

static void StPushCidr6(SPLIT_TUNNEL_CIDR6 **arr, UINT *count, UINT *cap, const SPLIT_TUNNEL_CIDR6 *c)
{
	if (*count >= *cap)
	{
		UINT new_cap = (*cap == 0) ? 32 : (*cap * 2);
		*arr = ReAlloc(*arr, sizeof(SPLIT_TUNNEL_CIDR6) * new_cap);
		*cap = new_cap;
	}
	(*arr)[*count] = *c;
	(*count)++;
}

static void StLoadIpLinesFromBuf(BUF *b, bool include_ipv6,
	SPLIT_TUNNEL_RANGE4 **ranges4, UINT *num4, UINT *cap4,
	SPLIT_TUNNEL_CIDR6 **cidrs6, UINT *num6, UINT *cap6,
	UINT *out_added4)
{
	char line[256];
	bool first_line = true;
	UINT added4 = 0;

	if (b == NULL)
	{
		return;
	}
	b->Current = 0;
	while (StReadNextLine(b, line, sizeof(line)))
	{
		char *p = line;
		SPLIT_TUNNEL_CIDR4 c4;
		SPLIT_TUNNEL_CIDR6 c6;

		if (first_line)
		{
			first_line = false;
			if ((UCHAR)p[0] == 0xEF && (UCHAR)p[1] == 0xBB && (UCHAR)p[2] == 0xBF)
			{
				p += 3;
			}
		}

		StTrimInPlace(p);
		StStripInlineComment(p);
		if (StIsCommentOrEmpty(p))
		{
			continue;
		}
		if (SplitTunnelParseCidr4(p, &c4))
		{
			StPushRange4(ranges4, num4, cap4, &c4);
			added4++;
		}
		else if (include_ipv6 && SplitTunnelParseCidr6(p, &c6))
		{
			StPushCidr6(cidrs6, num6, cap6, &c6);
		}
	}
	if (out_added4 != NULL)
	{
		*out_added4 = added4;
	}
}

SPLIT_TUNNEL_RULES *SplitTunnelCompileRules(const SPLIT_TUNNEL_CONFIG *cfg)
{
	SPLIT_TUNNEL_RULES *rules = ZeroMalloc(sizeof(SPLIT_TUNNEL_RULES));
	SPLIT_TUNNEL_RANGE4 *ranges4 = NULL;
	UINT num4 = 0, cap4 = 0;
	SPLIT_TUNNEL_CIDR6 *cidrs6 = NULL;
	UINT num6 = 0, cap6 = 0;
	UINT i;
	LIST *countries;

	if (cfg == NULL)
	{
		return rules;
	}

	// 1. Parse explicit IP/CIDR list
	if (cfg->IpLines != NULL)
	{
		for (i = 0; i < LIST_NUM(cfg->IpLines); i++)
		{
			char *line = (char *)LIST_DATA(cfg->IpLines, i);
			SPLIT_TUNNEL_CIDR4 c4;
			SPLIT_TUNNEL_CIDR6 c6;
			if (SplitTunnelParseCidr4(line, &c4))
			{
				StPushRange4(&ranges4, &num4, &cap4, &c4);
			}
			else if (cfg->IncludeIPv6 && SplitTunnelParseCidr6(line, &c6))
			{
				StPushCidr6(&cidrs6, &num6, &cap6, &c6);
			}
		}
	}

	// 2. Load GeoIP country zone files
	countries = SplitTunnelParseCountryCodes(cfg->GeoIpCountries);
	for (i = 0; i < LIST_NUM(countries); i++)
	{
		char *cc = (char *)LIST_DATA(countries, i);
		wchar_t zone_path[SPLIT_TUNNEL_MAX_PATH_LEN];
		if (SplitTunnelGetGeoIpFilePathW(cc, zone_path, sizeof(zone_path)))
		{
			BUF *zb = ReadDumpW(zone_path);
			if (zb != NULL)
			{
				UINT added = 0;
				StLoadIpLinesFromBuf(zb, cfg->IncludeIPv6, &ranges4, &num4, &cap4, &cidrs6, &num6, &cap6, &added);
				rules->GeoIpFileCount++;
				rules->GeoIpRawCidrCount += added;
				FreeBuf(zb);
			}
		}
	}
	SplitTunnelFreeStringList(countries);

	// 3. Aggregate IPv4 CIDR ranges
	rules->RawCidr4Count = num4;
	if (num4 > 0)
	{
		rules->NumCidr4 = SplitTunnelAggregateRanges4(ranges4, num4, &rules->Cidr4);
		Free(ranges4);
	}
	rules->Cidr6 = cidrs6;
	rules->NumCidr6 = num6;

	// 4. Compile domain rules
	if (cfg->Domains != NULL && LIST_NUM(cfg->Domains) > 0)
	{
		UINT dcap = LIST_NUM(cfg->Domains);
		rules->Domains = ZeroMalloc(sizeof(SPLIT_TUNNEL_DOMAIN) * dcap);
		for (i = 0; i < dcap; i++)
		{
			char norm[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
			SplitTunnelNormalizeDomainLine((char *)LIST_DATA(cfg->Domains, i), norm, sizeof(norm));
			if (norm[0] == '\0')
			{
				continue;
			}
			if (norm[0] == '*' && norm[1] == '.' && norm[2] != '\0')
			{
				rules->Domains[rules->NumDomains].Wildcard = true;
				StrCpy(rules->Domains[rules->NumDomains].Pattern,
					sizeof(rules->Domains[rules->NumDomains].Pattern), norm + 2);
				rules->NumDomains++;
			}
			else
			{
				rules->Domains[rules->NumDomains].Wildcard = false;
				StrCpy(rules->Domains[rules->NumDomains].Pattern,
					sizeof(rules->Domains[rules->NumDomains].Pattern), norm);
				rules->NumDomains++;
			}
		}
	}

	return rules;
}

void SplitTunnelFreeRules(SPLIT_TUNNEL_RULES *rules)
{
	if (rules == NULL)
	{
		return;
	}
	Free(rules->Cidr4);
	Free(rules->Cidr6);
	Free(rules->Domains);
	Free(rules);
}

bool SplitTunnelMatchDomain(const SPLIT_TUNNEL_RULES *rules, const char *domain)
{
	char d[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
	UINT dlen, i;

	if (rules == NULL || rules->NumDomains == 0 || domain == NULL)
	{
		return false;
	}

	StrCpy(d, sizeof(d), (char *)domain);
	StTrimInPlace(d);
	StToLowerInPlace(d);
	dlen = StrLen(d);
	while (dlen > 0 && d[dlen - 1] == '.')
	{
		d[--dlen] = '\0';
	}
	if (dlen == 0)
	{
		return false;
	}

	for (i = 0; i < rules->NumDomains; i++)
	{
		const SPLIT_TUNNEL_DOMAIN *r = &rules->Domains[i];
		UINT plen = StrLen((char *)r->Pattern);
		if (plen == 0)
		{
			continue;
		}
		if (r->Wildcard)
		{
			if (dlen == plen && strcmp(d, r->Pattern) == 0)
			{
				return true;
			}
			if (dlen > plen && d[dlen - plen - 1] == '.' && strcmp(d + dlen - plen, r->Pattern) == 0)
			{
				return true;
			}
		}
		else
		{
			if (dlen == plen && strcmp(d, r->Pattern) == 0)
			{
				return true;
			}
		}
	}
	return false;
}

static UINT64 StFileStampW(const wchar_t *path)
{
#ifdef OS_WIN32
	WIN32_FILE_ATTRIBUTE_DATA fad;
	if (path == NULL || !GetFileAttributesExW(path, GetFileExInfoStandard, &fad))
	{
		return 0;
	}
	{
		UINT64 wt = (((UINT64)fad.ftLastWriteTime.dwHighDateTime) << 32) |
			((UINT64)fad.ftLastWriteTime.dwLowDateTime);
		UINT64 sz = (((UINT64)fad.nFileSizeHigh) << 32) | ((UINT64)fad.nFileSizeLow);
		return wt ^ (sz * 1315423911ULL);
	}
#else
	(void)path;
	return 0;
#endif
}

UINT64 SplitTunnelGetConfigStamp(const SPLIT_TUNNEL_CONFIG *cfg)
{
	wchar_t path[SPLIT_TUNNEL_MAX_PATH_LEN];
	UINT64 stamp = 0;
	if (SplitTunnelGetConfigPathW(path, sizeof(path)))
	{
		stamp ^= StFileStampW(path);
	}
	if (cfg != NULL)
	{
		LIST *countries = SplitTunnelParseCountryCodes(cfg->GeoIpCountries);
		UINT i;
		for (i = 0; i < LIST_NUM(countries); i++)
		{
			wchar_t zp[SPLIT_TUNNEL_MAX_PATH_LEN];
			if (SplitTunnelGetGeoIpFilePathW((char *)LIST_DATA(countries, i), zp, sizeof(zp)))
			{
				stamp = (stamp * 1099511628211ULL) ^ StFileStampW(zp);
			}
		}
		SplitTunnelFreeStringList(countries);
	}
	return stamp;
}

bool SplitTunnelValidateGeoIpFileW(const wchar_t *path, UINT *out_valid_entries)
{
	BUF *b;
	char line[256];
	UINT count = 0;
	bool first_line = true;

	if (out_valid_entries != NULL)
	{
		*out_valid_entries = 0;
	}
	if (path == NULL)
	{
		return false;
	}
	b = ReadDumpW((wchar_t *)path);
	if (b == NULL)
	{
		return false;
	}

	while (StReadNextLine(b, line, sizeof(line)))
	{
		char *p = line;
		SPLIT_TUNNEL_CIDR4 c4;
		SPLIT_TUNNEL_CIDR6 c6;

		if (first_line)
		{
			first_line = false;
			if ((UCHAR)p[0] == 0xEF && (UCHAR)p[1] == 0xBB && (UCHAR)p[2] == 0xBF)
			{
				p += 3;
			}
		}
		StTrimInPlace(p);
		StStripInlineComment(p);
		if (StIsCommentOrEmpty(p))
		{
			continue;
		}
		if (SplitTunnelParseCidr4(p, &c4) || SplitTunnelParseCidr6(p, &c6))
		{
			count++;
		}
	}
	FreeBuf(b);

	if (out_valid_entries != NULL)
	{
		*out_valid_entries = count;
	}
	return (count > 0);
}

UINT SplitTunnelCountGeoIpEntries(const char *country_code, UINT64 *out_file_size, bool *out_exists)
{
	wchar_t path[SPLIT_TUNNEL_MAX_PATH_LEN];
	UINT count = 0;
	if (out_file_size != NULL)
	{
		*out_file_size = 0;
	}
	if (out_exists != NULL)
	{
		*out_exists = false;
	}
	if (!SplitTunnelGetGeoIpFilePathW(country_code, path, sizeof(path)))
	{
		return 0;
	}
#ifdef OS_WIN32
	{
		WIN32_FILE_ATTRIBUTE_DATA fad;
		if (GetFileAttributesExW(path, GetFileExInfoStandard, &fad))
		{
			if (out_exists != NULL)
			{
				*out_exists = true;
			}
			if (out_file_size != NULL)
			{
				*out_file_size = (((UINT64)fad.nFileSizeHigh) << 32) | ((UINT64)fad.nFileSizeLow);
			}
			SplitTunnelValidateGeoIpFileW(path, &count);
		}
	}
#endif
	return count;
}
