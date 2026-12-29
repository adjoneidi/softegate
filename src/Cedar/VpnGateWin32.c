// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module
//
// VpnGateWin32.c
// Native Win32 browser for VPN Gate Public VPN Relay Servers.
// Fetches the public CSV API (https://www.vpngate.net/api/iphone/), caches it
// under C:\ProgramData\SoftEtherVPN\vpngate_cache.csv, supports mirror URLs,
// local CSV import, filtering, sorting, and one-click SoftEther SSL-VPN connect
// (fully integrated with Split Tunneling rules).

#ifdef OS_WIN32

#include "VpnGate.h"

#include "SplitTunnel.h"

#include "Mayaqua/Internat.h"
#include "Mayaqua/Kernel.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "comctl32.lib")

#define VG_MAX_URL_LEN			512
#define VG_MAX_SERVERS			1024

// Control IDs
#define VG_IDC_URL				2001
#define VG_IDC_REFRESH			2002
#define VG_IDC_IMPORT			2003
#define VG_IDC_FILTER			2004
#define VG_IDC_LIST				2005
#define VG_IDC_PORT				2006
#define VG_IDC_USE_HOSTNAME		2007
#define VG_IDC_STATUS			2008
#define VG_IDC_SPLIT_TUNNEL		2009
#define VG_IDC_CONNECT			IDOK
#define VG_IDC_CLOSE			IDCANCEL

#define VG_WM_REFRESH_DONE		(WM_USER + 220)

// Column indices
#define VG_COL_COUNTRY			0
#define VG_COL_HOST				1
#define VG_COL_IP				2
#define VG_COL_SPEED			3
#define VG_COL_PING				4
#define VG_COL_SESSIONS			5
#define VG_COL_SCORE			6
#define VG_COL_UPTIME			7
#define VG_COL_OPERATOR			8
#define VG_COL_COUNT			9

typedef struct VG_SERVER
{
	char HostName[128];
	char Ip[64];
	UINT64 Score;
	UINT Ping;
	UINT64 SpeedBps;
	char CountryLong[96];
	char CountryShort[16];
	UINT NumVpnSessions;
	UINT64 UptimeMs;
	char Operator[128];
	UINT HintPort;				// Extracted from OpenVPN config if present, else 443
} VG_SERVER;

typedef struct VG_DLG_CTX
{
	HWND hWnd;
	HFONT hFont;
	HFONT hBoldFont;
	bool Closed;
	bool Downloading;
	bool Connected;

	VG_SERVER *Servers;
	UINT NumServers;
	int SortCol;
	bool SortAsc;

	VPNGATE_CONNECT_PROC ConnectProc;
	VPNGATE_SPLIT_TUNNEL_PROC SplitTunnelProc;
} VG_DLG_CTX;

typedef struct VG_DL_PARAM
{
	HWND hWnd;
	char Url[VG_MAX_URL_LEN];
	bool Ok;
	HRESULT Hr;
	UINT LoadedCount;
} VG_DL_PARAM;

static bool VgGetCachePathW(wchar_t *dst, UINT dst_size)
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
	UniFormat(dst, dst_size, L"%s\\vpngate_cache.csv", dir);
	return true;
}

static UINT64 VgParseUint64(const char *s)
{
	UINT64 v = 0;
	if (s == NULL)
	{
		return 0;
	}
	while (*s == ' ' || *s == '\t')
	{
		s++;
	}
	while (*s >= '0' && *s <= '9')
	{
		v = v * 10 + (UINT64)(*s - '0');
		s++;
	}
	return v;
}

static bool VgReadNextLine(BUF *b, char *out, UINT out_size)
{
	UINT pos = 0;
	UCHAR c;
	if (b == NULL || out == NULL || out_size == 0 || b->Current >= b->Size)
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

// Extract the n-th CSV field (0-based) from a line, handling basic RFC 4180 quotes
static bool VgGetCsvField(const char *line, UINT target_col, char *out, UINT out_size)
{
	const char *p = line;
	UINT col = 0;
	UINT len = 0;
	bool in_quotes = false;

	if (line == NULL || out == NULL || out_size == 0)
	{
		return false;
	}
	out[0] = '\0';

	while (*p != '\0')
	{
		char c = *p;
		if (c == '"')
		{
			if (in_quotes && p[1] == '"')
			{
				if (col == target_col && len + 1 < out_size)
				{
					out[len++] = '"';
				}
				p += 2;
				continue;
			}
			in_quotes = !in_quotes;
			p++;
			continue;
		}
		if (c == ',' && !in_quotes)
		{
			if (col == target_col)
			{
				out[len] = '\0';
				return true;
			}
			col++;
			p++;
			continue;
		}
		if (col == target_col && len + 1 < out_size)
		{
			out[len++] = c;
		}
		p++;
	}

	if (col == target_col)
	{
		out[len] = '\0';
		return true;
	}
	return false;
}

static bool VgIsValidIpv4(const char *s)
{
	UINT parts = 0;
	const char *p = s;
	if (s == NULL || s[0] == '\0')
	{
		return false;
	}
	while (parts < 4)
	{
		UINT val = 0, digits = 0;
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
		parts++;
		if (parts < 4)
		{
			if (*p != '.')
			{
				return false;
			}
			p++;
		}
	}
	return (*p == '\0');
}

static UINT VgParseCsvFileW(const wchar_t *path, VG_SERVER **out_servers)
{
	BUF *b;
	char *line;
	UINT line_cap = 32768;
	VG_SERVER *arr;
	UINT count = 0;
	UINT cap = 128;

	if (out_servers == NULL)
	{
		return 0;
	}
	*out_servers = NULL;
	if (path == NULL)
	{
		return 0;
	}

	b = ReadDumpW((wchar_t *)path);
	if (b == NULL)
	{
		return 0;
	}

	line = Malloc(line_cap);
	arr = ZeroMalloc(sizeof(VG_SERVER) * cap);

	while (VgReadNextLine(b, line, line_cap) && count < VG_MAX_SERVERS)
	{
		char f[256];
		VG_SERVER srv;
		char *p = line;

		// Skip UTF-8 BOM if present
		if ((UCHAR)p[0] == 0xEF && (UCHAR)p[1] == 0xBB && (UCHAR)p[2] == 0xBF)
		{
			p += 3;
		}
		if (p[0] == '\0' || p[0] == '*' || p[0] == '#')
		{
			continue;
		}

		Zero(&srv, sizeof(srv));
		srv.HintPort = 443;

		if (!VgGetCsvField(p, 0, srv.HostName, sizeof(srv.HostName)))
		{
			continue;
		}
		Trim(srv.HostName);

		if (!VgGetCsvField(p, 1, srv.Ip, sizeof(srv.Ip)))
		{
			continue;
		}
		Trim(srv.Ip);
		if (!VgIsValidIpv4(srv.Ip))
		{
			continue;
		}

		if (VgGetCsvField(p, 2, f, sizeof(f)))
		{
			srv.Score = VgParseUint64(f);
		}
		if (VgGetCsvField(p, 3, f, sizeof(f)))
		{
			srv.Ping = (UINT)VgParseUint64(f);
		}
		if (VgGetCsvField(p, 4, f, sizeof(f)))
		{
			srv.SpeedBps = VgParseUint64(f);
		}
		VgGetCsvField(p, 5, srv.CountryLong, sizeof(srv.CountryLong));
		Trim(srv.CountryLong);
		VgGetCsvField(p, 6, srv.CountryShort, sizeof(srv.CountryShort));
		Trim(srv.CountryShort);
		if (VgGetCsvField(p, 7, f, sizeof(f)))
		{
			srv.NumVpnSessions = (UINT)VgParseUint64(f);
		}
		if (VgGetCsvField(p, 8, f, sizeof(f)))
		{
			srv.UptimeMs = VgParseUint64(f);
		}
		VgGetCsvField(p, 12, srv.Operator, sizeof(srv.Operator));
		Trim(srv.Operator);

		if (count >= cap)
		{
			cap *= 2;
			arr = ReAlloc(arr, sizeof(VG_SERVER) * cap);
		}
		arr[count++] = srv;
	}

	Free(line);
	FreeBuf(b);

	if (count == 0)
	{
		Free(arr);
		return 0;
	}

	*out_servers = arr;
	return count;
}

static int g_vg_sort_col = VG_COL_SCORE;
static bool g_vg_sort_asc = false;

static int VgCompareServers(const void *a, const void *b)
{
	const VG_SERVER *sa = (const VG_SERVER *)a;
	const VG_SERVER *sb = (const VG_SERVER *)b;
	int r = 0;

	switch (g_vg_sort_col)
	{
	case VG_COL_COUNTRY:
		r = StrCmpi((char *)sa->CountryLong, (char *)sb->CountryLong);
		break;
	case VG_COL_HOST:
		r = StrCmpi((char *)sa->HostName, (char *)sb->HostName);
		break;
	case VG_COL_IP:
		r = StrCmpi((char *)sa->Ip, (char *)sb->Ip);
		break;
	case VG_COL_SPEED:
		if (sa->SpeedBps < sb->SpeedBps) r = -1;
		else if (sa->SpeedBps > sb->SpeedBps) r = 1;
		break;
	case VG_COL_PING:
		if (sa->Ping < sb->Ping) r = -1;
		else if (sa->Ping > sb->Ping) r = 1;
		break;
	case VG_COL_SESSIONS:
		if (sa->NumVpnSessions < sb->NumVpnSessions) r = -1;
		else if (sa->NumVpnSessions > sb->NumVpnSessions) r = 1;
		break;
	case VG_COL_SCORE:
		if (sa->Score < sb->Score) r = -1;
		else if (sa->Score > sb->Score) r = 1;
		break;
	case VG_COL_UPTIME:
		if (sa->UptimeMs < sb->UptimeMs) r = -1;
		else if (sa->UptimeMs > sb->UptimeMs) r = 1;
		break;
	case VG_COL_OPERATOR:
		r = StrCmpi((char *)sa->Operator, (char *)sb->Operator);
		break;
	}

	return g_vg_sort_asc ? r : -r;
}

static bool VgContainsInsensitive(const char *haystack, const char *needle)
{
	if (needle == NULL || needle[0] == '\0')
	{
		return true;
	}
	if (haystack == NULL || haystack[0] == '\0')
	{
		return false;
	}
	return (SearchStrEx((char *)haystack, (char *)needle, 0, false) != INFINITE);
}

static void VgFormatUptime(UINT64 ms, wchar_t *out, UINT out_bytes)
{
	UINT64 secs = ms / 1000ULL;
	UINT64 mins = secs / 60ULL;
	UINT64 hours = mins / 60ULL;
	UINT64 days = hours / 24ULL;
	if (days > 0)
	{
		UniFormat(out, out_bytes, L"%I64ud %I64uh", days, hours % 24ULL);
	}
	else if (hours > 0)
	{
		UniFormat(out, out_bytes, L"%I64uh %I64um", hours, mins % 60ULL);
	}
	else
	{
		UniFormat(out, out_bytes, L"%I64um", mins);
	}
}

static void VgSetItemTextW(HWND hList, int row, int col, const wchar_t *text)
{
	LVITEMW lvi;
	Zero(&lvi, sizeof(lvi));
	lvi.iSubItem = col;
	lvi.pszText = (wchar_t *)text;
	SendMessageW(hList, LVM_SETITEMTEXTW, (WPARAM)row, (LPARAM)&lvi);
}

static void VgPopulateListView(VG_DLG_CTX *ctx)
{
	HWND hList = GetDlgItem(ctx->hWnd, VG_IDC_LIST);
	wchar_t filter_w[128];
	char filter[256];
	UINT i, shown = 0;

	if (hList == NULL)
	{
		return;
	}

	Zero(filter_w, sizeof(filter_w));
	GetDlgItemTextW(ctx->hWnd, VG_IDC_FILTER, filter_w, (int)(sizeof(filter_w) / sizeof(wchar_t)) - 1);
	UniToUtf8((BYTE *)filter, sizeof(filter), filter_w);
	Trim(filter);

	SendMessageW(hList, WM_SETREDRAW, FALSE, 0);
	ListView_DeleteAllItems(hList);

	if (ctx->Servers != NULL && ctx->NumServers > 0)
	{
		g_vg_sort_col = ctx->SortCol;
		g_vg_sort_asc = ctx->SortAsc;
		qsort(ctx->Servers, ctx->NumServers, sizeof(VG_SERVER), VgCompareServers);

		for (i = 0; i < ctx->NumServers; i++)
		{
			VG_SERVER *s = &ctx->Servers[i];
			LVITEMW item;
			wchar_t cell[256];
			int row;

			if (filter[0] != '\0')
			{
				if (!VgContainsInsensitive(s->CountryLong, filter) &&
					!VgContainsInsensitive(s->CountryShort, filter) &&
					!VgContainsInsensitive(s->HostName, filter) &&
					!VgContainsInsensitive(s->Ip, filter) &&
					!VgContainsInsensitive(s->Operator, filter))
				{
					continue;
				}
			}

			Zero(&item, sizeof(item));
			item.mask = LVIF_TEXT | LVIF_PARAM;
			item.iItem = (int)shown;
			item.lParam = (LPARAM)i;
			if (s->CountryShort[0] != '\0')
			{
				UniFormat(cell, sizeof(cell), L"%S (%S)", s->CountryLong, s->CountryShort);
			}
			else
			{
				Utf8ToUni(cell, sizeof(cell), (BYTE *)s->CountryLong, StrLen(s->CountryLong));
			}
			item.pszText = cell;
			row = (int)SendMessageW(hList, LVM_INSERTITEMW, 0, (LPARAM)&item);
			if (row < 0)
			{
				continue;
			}

			Utf8ToUni(cell, sizeof(cell), (BYTE *)s->HostName, StrLen(s->HostName));
			VgSetItemTextW(hList, row, VG_COL_HOST, cell);

			Utf8ToUni(cell, sizeof(cell), (BYTE *)s->Ip, StrLen(s->Ip));
			VgSetItemTextW(hList, row, VG_COL_IP, cell);

			UniFormat(cell, sizeof(cell), L"%.2f", (double)s->SpeedBps / 1000000.0);
			VgSetItemTextW(hList, row, VG_COL_SPEED, cell);

			if (s->Ping > 0)
			{
				UniFormat(cell, sizeof(cell), L"%u", s->Ping);
			}
			else
			{
				UniStrCpy(cell, sizeof(cell), L"-");
			}
			VgSetItemTextW(hList, row, VG_COL_PING, cell);

			UniFormat(cell, sizeof(cell), L"%u", s->NumVpnSessions);
			VgSetItemTextW(hList, row, VG_COL_SESSIONS, cell);

			UniFormat(cell, sizeof(cell), L"%I64u", s->Score);
			VgSetItemTextW(hList, row, VG_COL_SCORE, cell);

			VgFormatUptime(s->UptimeMs, cell, sizeof(cell));
			VgSetItemTextW(hList, row, VG_COL_UPTIME, cell);

			Utf8ToUni(cell, sizeof(cell), (BYTE *)s->Operator, StrLen(s->Operator));
			VgSetItemTextW(hList, row, VG_COL_OPERATOR, cell);

			shown++;
		}
	}

	SendMessageW(hList, WM_SETREDRAW, TRUE, 0);
	InvalidateRect(hList, NULL, TRUE);

	{
		wchar_t status[256];
		if (ctx->NumServers == 0)
		{
			UniStrCpy(status, sizeof(status), L"No servers loaded yet. Click 'Refresh List' or 'Import CSV...'.");
		}
		else if (filter[0] != '\0')
		{
			UniFormat(status, sizeof(status), L"Showing %u of %u VPN Gate relay servers (double-click to connect).",
				shown, ctx->NumServers);
		}
		else
		{
			UniFormat(status, sizeof(status), L"Loaded %u VPN Gate relay servers (double-click a server to connect).",
				ctx->NumServers);
		}
		SetDlgItemTextW(ctx->hWnd, VG_IDC_STATUS, status);
	}
}

static void VgDownloadThread(THREAD *t, void *param)
{
	VG_DL_PARAM *p = (VG_DL_PARAM *)param;
	wchar_t url_w[VG_MAX_URL_LEN];
	wchar_t cache_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	wchar_t tmp_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	VG_SERVER *test_arr = NULL;
	(void)t;

	Utf8ToUni(url_w, sizeof(url_w), (BYTE *)p->Url, StrLen(p->Url));
	if (!VgGetCachePathW(cache_path, sizeof(cache_path)))
	{
		p->Ok = false;
		p->Hr = E_FAIL;
		PostMessageW(p->hWnd, VG_WM_REFRESH_DONE, 0, (LPARAM)p);
		return;
	}
	UniFormat(tmp_path, sizeof(tmp_path), L"%s.tmp", cache_path);
	DeleteFileW(tmp_path);

	p->Hr = URLDownloadToFileW(NULL, url_w, tmp_path, 0, NULL);
	if (SUCCEEDED(p->Hr))
	{
		UINT cnt = VgParseCsvFileW(tmp_path, &test_arr);
		Free(test_arr);
		if (cnt > 0)
		{
			MoveFileExW(tmp_path, cache_path, MOVEFILE_REPLACE_EXISTING);
			p->Ok = true;
			p->LoadedCount = cnt;
		}
		else
		{
			DeleteFileW(tmp_path);
			p->Ok = false;
			p->Hr = E_UNEXPECTED;
		}
	}
	else
	{
		DeleteFileW(tmp_path);
		p->Ok = false;
	}

	PostMessageW(p->hWnd, VG_WM_REFRESH_DONE, p->Ok ? 1 : 0, (LPARAM)p);
}

static void VgLoadFromCache(VG_DLG_CTX *ctx)
{
	wchar_t cache_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	Free(ctx->Servers);
	ctx->Servers = NULL;
	ctx->NumServers = 0;

	if (VgGetCachePathW(cache_path, sizeof(cache_path)))
	{
		ctx->NumServers = VgParseCsvFileW(cache_path, &ctx->Servers);
	}
	VgPopulateListView(ctx);
}

static void VgStartDownload(VG_DLG_CTX *ctx)
{
	wchar_t url_w[VG_MAX_URL_LEN];
	VG_DL_PARAM *p;
	THREAD *th;

	if (ctx->Downloading)
	{
		return;
	}
	Zero(url_w, sizeof(url_w));
	GetDlgItemTextW(ctx->hWnd, VG_IDC_URL, url_w, (int)(sizeof(url_w) / sizeof(wchar_t)) - 1);

	p = ZeroMalloc(sizeof(VG_DL_PARAM));
	p->hWnd = ctx->hWnd;
	UniToUtf8((BYTE *)p->Url, sizeof(p->Url), url_w);
	Trim(p->Url);
	if (p->Url[0] == '\0')
	{
		StrCpy(p->Url, sizeof(p->Url), VPNGATE_DEFAULT_API_URL);
	}

	ctx->Downloading = true;
	EnableWindow(GetDlgItem(ctx->hWnd, VG_IDC_REFRESH), FALSE);
	SetDlgItemTextW(ctx->hWnd, VG_IDC_REFRESH, L"Refreshing...");
	SetDlgItemTextW(ctx->hWnd, VG_IDC_STATUS, L"Downloading public relay server list from VPN Gate...");

	th = NewThread(VgDownloadThread, p);
	if (th != NULL)
	{
		ReleaseThread(th);
	}
	else
	{
		ctx->Downloading = false;
		EnableWindow(GetDlgItem(ctx->hWnd, VG_IDC_REFRESH), TRUE);
		SetDlgItemTextW(ctx->hWnd, VG_IDC_REFRESH, L"Refresh List");
		Free(p);
	}
}

static void VgImportCsv(VG_DLG_CTX *ctx)
{
	OPENFILENAMEW ofn;
	wchar_t file_buf[MAX_PATH];
	wchar_t cache_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	VG_SERVER *test_arr = NULL;
	UINT cnt;

	Zero(file_buf, sizeof(file_buf));
	Zero(&ofn, sizeof(ofn));
	ofn.lStructSize = sizeof(ofn);
	ofn.hwndOwner = ctx->hWnd;
	ofn.lpstrFilter = L"VPN Gate CSV Files (*.csv;*.txt)\0*.csv;*.txt\0All Files (*.*)\0*.*\0\0";
	ofn.lpstrFile = file_buf;
	ofn.nMaxFile = MAX_PATH;
	ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
	ofn.lpstrTitle = L"Import VPN Gate server list CSV";

	if (!GetOpenFileNameW(&ofn))
	{
		return;
	}
	cnt = VgParseCsvFileW(file_buf, &test_arr);
	if (cnt == 0)
	{
		Free(test_arr);
		MessageBoxW(ctx->hWnd, L"No valid VPN Gate relay servers found in the selected file.",
			L"VPN Gate Import", MB_ICONERROR);
		return;
	}
	Free(ctx->Servers);
	ctx->Servers = test_arr;
	ctx->NumServers = cnt;
	if (VgGetCachePathW(cache_path, sizeof(cache_path)))
	{
		CopyFileW(file_buf, cache_path, FALSE);
	}
	VgPopulateListView(ctx);
}

static void VgConnectSelected(VG_DLG_CTX *ctx)
{
	HWND hList = GetDlgItem(ctx->hWnd, VG_IDC_LIST);
	int sel = (int)SendMessageW(hList, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
	LVITEMW item;
	VG_SERVER *s;
	wchar_t port_w[32];
	UINT port = 443;
	bool use_host;
	char host[128];

	if (sel < 0)
	{
		MessageBoxW(ctx->hWnd, L"Please select a VPN Gate relay server from the list first.",
			L"VPN Gate", MB_ICONINFORMATION);
		return;
	}

	Zero(&item, sizeof(item));
	item.mask = LVIF_PARAM;
	item.iItem = sel;
	if (!SendMessageW(hList, LVM_GETITEMW, 0, (LPARAM)&item))
	{
		return;
	}
	if ((UINT)item.lParam >= ctx->NumServers)
	{
		return;
	}
	s = &ctx->Servers[(UINT)item.lParam];

	Zero(port_w, sizeof(port_w));
	GetDlgItemTextW(ctx->hWnd, VG_IDC_PORT, port_w, (int)(sizeof(port_w) / sizeof(wchar_t)) - 1);
	port = (UINT)_wtoi(port_w);
	if (port == 0 || port > 65535)
	{
		port = 443;
	}

	use_host = (IsDlgButtonChecked(ctx->hWnd, VG_IDC_USE_HOSTNAME) == BST_CHECKED);
	if (use_host && s->HostName[0] != '\0')
	{
		if (SearchStrEx(s->HostName, ".", 0, false) != INFINITE)
		{
			StrCpy(host, sizeof(host), s->HostName);
		}
		else
		{
			Format(host, sizeof(host), "%s.opengw.net", s->HostName);
		}
	}
	else
	{
		StrCpy(host, sizeof(host), s->Ip);
	}

	if (ctx->ConnectProc != NULL)
	{
		HWND hParent = GetParent(ctx->hWnd);
		if (ctx->ConnectProc(hParent != NULL ? hParent : ctx->hWnd, host, port, s->CountryShort, s->Ip))
		{
			ctx->Connected = true;
			ctx->Closed = true;
			DestroyWindow(ctx->hWnd);
		}
	}
}

static HWND VgCreateCtrl(HWND parent, HFONT font, const wchar_t *cls, const wchar_t *text,
	DWORD style, DWORD exstyle, int x, int y, int w, int h, int id)
{
	HWND ctrl = CreateWindowExW(exstyle, cls, text, WS_CHILD | WS_VISIBLE | style,
		x, y, w, h, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
	if (ctrl != NULL && font != NULL)
	{
		SendMessageW(ctrl, WM_SETFONT, (WPARAM)font, TRUE);
	}
	return ctrl;
}

static void VgAddColumn(HWND hList, int col, const wchar_t *title, int width, int fmt)
{
	LVCOLUMNW lvc;
	Zero(&lvc, sizeof(lvc));
	lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM;
	lvc.fmt = fmt;
	lvc.cx = width;
	lvc.pszText = (wchar_t *)title;
	lvc.iSubItem = col;
	SendMessageW(hList, LVM_INSERTCOLUMNW, (WPARAM)col, (LPARAM)&lvc);
}

static LRESULT CALLBACK VgDialogWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
	VG_DLG_CTX *ctx = (VG_DLG_CTX *)GetWindowLongPtrW(hWnd, GWLP_USERDATA);

	switch (msg)
	{
	case WM_CREATE:
		{
			CREATESTRUCTW *cs = (CREATESTRUCTW *)lParam;
			HWND hList, hPort;
			const int pad = 12;
			const int full_w = 880;
			int y = 12;
			wchar_t url_w[VG_MAX_URL_LEN];

			ctx = (VG_DLG_CTX *)cs->lpCreateParams;
			SetWindowLongPtrW(hWnd, GWLP_USERDATA, (LONG_PTR)ctx);
			ctx->hWnd = hWnd;

			ctx->hFont = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
			ctx->hBoldFont = CreateFontW(-12, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

			// Row 1: API URL + Refresh + Import CSV
			VgCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"API URL:",
				0, 0, pad, y + 3, 56, 18, -1);
			Utf8ToUni(url_w, sizeof(url_w), (BYTE *)VPNGATE_DEFAULT_API_URL, StrLen(VPNGATE_DEFAULT_API_URL));
			VgCreateCtrl(hWnd, ctx->hFont, L"EDIT", url_w,
				ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, pad + 58, y, 420, 23, VG_IDC_URL);
			VgCreateCtrl(hWnd, ctx->hBoldFont, L"BUTTON", L"Refresh List",
				BS_PUSHBUTTON | WS_TABSTOP, 0, pad + 486, y - 1, 105, 25, VG_IDC_REFRESH);
			VgCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Import CSV...",
				BS_PUSHBUTTON | WS_TABSTOP, 0, pad + 598, y - 1, 100, 25, VG_IDC_IMPORT);
			VgCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"Filter:",
				0, 0, pad + 708, y + 3, 38, 18, -1);
			VgCreateCtrl(hWnd, ctx->hFont, L"EDIT", L"",
				ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, pad + 748, y, full_w - 748, 23, VG_IDC_FILTER);
			y += 32;

			// Main ListView
			hList = VgCreateCtrl(hWnd, ctx->hFont, WC_LISTVIEWW, L"",
				LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP | WS_BORDER,
				0, pad, y, full_w, 405, VG_IDC_LIST);
			SendMessageW(hList, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
				LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

			VgAddColumn(hList, VG_COL_COUNTRY, L"Country", 145, LVCFMT_LEFT);
			VgAddColumn(hList, VG_COL_HOST, L"DDNS Hostname", 130, LVCFMT_LEFT);
			VgAddColumn(hList, VG_COL_IP, L"IP Address", 108, LVCFMT_LEFT);
			VgAddColumn(hList, VG_COL_SPEED, L"Speed (Mbps)", 84, LVCFMT_RIGHT);
			VgAddColumn(hList, VG_COL_PING, L"Ping (ms)", 66, LVCFMT_RIGHT);
			VgAddColumn(hList, VG_COL_SESSIONS, L"Sessions", 62, LVCFMT_RIGHT);
			VgAddColumn(hList, VG_COL_SCORE, L"Score", 78, LVCFMT_RIGHT);
			VgAddColumn(hList, VG_COL_UPTIME, L"Uptime", 75, LVCFMT_RIGHT);
			VgAddColumn(hList, VG_COL_OPERATOR, L"Operator", 112, LVCFMT_LEFT);
			y += 414;

			// Options & status row
			VgCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"SSL-VPN Port:",
				0, 0, pad, y + 3, 84, 18, -1);
			hPort = VgCreateCtrl(hWnd, ctx->hFont, L"COMBOBOX", L"443",
				CBS_DROPDOWN | WS_VSCROLL | WS_TABSTOP, 0, pad + 86, y, 72, 160, VG_IDC_PORT);
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"443");
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"995");
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"1195");
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"1698");
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"1919");
			SendMessageW(hPort, CB_ADDSTRING, 0, (LPARAM)L"5555");
			SetDlgItemTextW(hWnd, VG_IDC_PORT, L"443");

			VgCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Use DDNS hostname (.opengw.net)",
				BS_AUTOCHECKBOX | WS_TABSTOP, 0, pad + 172, y + 2, 225, 20, VG_IDC_USE_HOSTNAME);

			VgCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Split Tunneling...",
				BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 332, y - 1, 118, 28, VG_IDC_SPLIT_TUNNEL);
			VgCreateCtrl(hWnd, ctx->hBoldFont, L"BUTTON", L"Connect",
				BS_DEFPUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 206, y - 1, 102, 28, VG_IDC_CONNECT);
			VgCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Close",
				BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 96, y - 1, 96, 28, VG_IDC_CLOSE);
			y += 32;

			VgCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"Loading cached VPN Gate relay list...",
				SS_ENDELLIPSIS, 0, pad, y, full_w, 18, VG_IDC_STATUS);

			ctx->SortCol = VG_COL_SCORE;
			ctx->SortAsc = false;
			VgLoadFromCache(ctx);
			if (ctx->NumServers == 0)
			{
				VgStartDownload(ctx);
			}
			return 0;
		}

	case VG_WM_REFRESH_DONE:
		{
			VG_DL_PARAM *p = (VG_DL_PARAM *)lParam;
			if (ctx != NULL)
			{
				ctx->Downloading = false;
				EnableWindow(GetDlgItem(hWnd, VG_IDC_REFRESH), TRUE);
				SetDlgItemTextW(hWnd, VG_IDC_REFRESH, L"Refresh List");
				if (wParam == 1)
				{
					VgLoadFromCache(ctx);
				}
				else
				{
					wchar_t msg[256];
					UniFormat(msg, sizeof(msg),
						L"Could not download VPN Gate list (0x%08X).\n"
						L"Try a mirror URL or click 'Import CSV...' to load a saved list.",
						p ? (UINT)p->Hr : 0);
					SetDlgItemTextW(hWnd, VG_IDC_STATUS,
						L"Download failed — showing cached list (if available).");
					MessageBoxW(hWnd, msg, L"VPN Gate Refresh", MB_ICONWARNING);
				}
			}
			Free(p);
			return 0;
		}

	case WM_NOTIFY:
		{
			NMHDR *nm = (NMHDR *)lParam;
			if (ctx != NULL && nm != NULL && nm->idFrom == VG_IDC_LIST)
			{
				if (nm->code == NM_DBLCLK)
				{
					VgConnectSelected(ctx);
					return 0;
				}
				if (nm->code == LVN_COLUMNCLICK)
				{
					NMLISTVIEW *lv = (NMLISTVIEW *)lParam;
					if (ctx->SortCol == lv->iSubItem)
					{
						ctx->SortAsc = !ctx->SortAsc;
					}
					else
					{
						ctx->SortCol = lv->iSubItem;
						ctx->SortAsc = (lv->iSubItem <= VG_COL_IP || lv->iSubItem == VG_COL_PING || lv->iSubItem == VG_COL_OPERATOR);
					}
					VgPopulateListView(ctx);
					return 0;
				}
			}
			break;
		}

	case WM_COMMAND:
		{
			int id = LOWORD(wParam);
			int code = HIWORD(wParam);
			if (ctx == NULL)
			{
				break;
			}
			if (id == VG_IDC_FILTER && code == EN_CHANGE)
			{
				VgPopulateListView(ctx);
				return 0;
			}
			if (id == VG_IDC_REFRESH)
			{
				VgStartDownload(ctx);
				return 0;
			}
			if (id == VG_IDC_IMPORT)
			{
				VgImportCsv(ctx);
				return 0;
			}
			if (id == VG_IDC_SPLIT_TUNNEL && ctx->SplitTunnelProc != NULL)
			{
				ctx->SplitTunnelProc(hWnd);
				return 0;
			}
			if (id == VG_IDC_CONNECT)
			{
				VgConnectSelected(ctx);
				return 0;
			}
			if (id == VG_IDC_CLOSE)
			{
				ctx->Closed = true;
				DestroyWindow(hWnd);
				return 0;
			}
			break;
		}

	case WM_CLOSE:
		if (ctx != NULL)
		{
			ctx->Closed = true;
		}
		DestroyWindow(hWnd);
		return 0;

	case WM_DESTROY:
		if (ctx != NULL)
		{
			if (ctx->hFont != NULL)
			{
				DeleteObject(ctx->hFont);
				ctx->hFont = NULL;
			}
			if (ctx->hBoldFont != NULL)
			{
				DeleteObject(ctx->hBoldFont);
				ctx->hBoldFont = NULL;
			}
			ctx->Closed = true;
		}
		return 0;
	}

	return DefWindowProcW(hWnd, msg, wParam, lParam);
}

void VpnGateShowDialog(void *parent_hwnd, VPNGATE_CONNECT_PROC connect_proc,
	VPNGATE_SPLIT_TUNNEL_PROC split_tunnel_proc)
{
	static bool class_registered = false;
	const wchar_t *cls_name = L"SoftEtherVpnGateDlgClass";
	HWND hParent = (HWND)parent_hwnd;
	HWND hDlg;
	VG_DLG_CTX ctx;
	RECT pr;
	int win_w = 920, win_h = 560;
	int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
	bool parent_was_enabled = false;
	MSG msg;

	InitCommonControls();

	if (!class_registered)
	{
		WNDCLASSEXW wc;
		Zero(&wc, sizeof(wc));
		wc.cbSize = sizeof(wc);
		wc.lpfnWndProc = VgDialogWndProc;
		wc.hInstance = GetModuleHandleW(NULL);
		wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512)); // IDC_ARROW
		wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
		wc.lpszClassName = cls_name;
		RegisterClassExW(&wc);
		class_registered = true;
	}

	Zero(&ctx, sizeof(ctx));
	ctx.ConnectProc = connect_proc;
	ctx.SplitTunnelProc = split_tunnel_proc;

	if (hParent != NULL && IsWindow(hParent) && GetWindowRect(hParent, &pr))
	{
		x = pr.left + ((pr.right - pr.left) - win_w) / 2;
		y = pr.top + ((pr.bottom - pr.top) - win_h) / 2;
		if (x < 0) x = 20;
		if (y < 0) y = 20;
		parent_was_enabled = (IsWindowEnabled(hParent) != FALSE);
		if (parent_was_enabled)
		{
			EnableWindow(hParent, FALSE);
		}
	}

	hDlg = CreateWindowExW(
		WS_EX_DLGMODALFRAME,
		cls_name,
		L"VPN Gate Public VPN Relay Servers",
		WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
		x, y, win_w, win_h,
		hParent, NULL, GetModuleHandleW(NULL), &ctx);

	if (hDlg == NULL)
	{
		if (parent_was_enabled)
		{
			EnableWindow(hParent, TRUE);
		}
		return;
	}

	while (!ctx.Closed && IsWindow(hDlg))
	{
		BOOL gm = GetMessageW(&msg, NULL, 0, 0);
		if (gm <= 0)
		{
			if (gm == 0)
			{
				PostQuitMessage((int)msg.wParam);
			}
			break;
		}
		if (!IsDialogMessageW(hDlg, &msg))
		{
			TranslateMessage(&msg);
			DispatchMessageW(&msg);
		}
	}

	if (parent_was_enabled && hParent != NULL && IsWindow(hParent))
	{
		EnableWindow(hParent, TRUE);
		SetForegroundWindow(hParent);
	}
	Free(ctx.Servers);
}

void VpnGateInstallMainMenu(void *hmenu)
{
	HMENU hRoot = (HMENU)hmenu;
	int top_count, i;
	if (hRoot == NULL)
	{
		return;
	}
	top_count = GetMenuItemCount(hRoot);
	for (i = 0; i < top_count; i++)
	{
		HMENU hSub = GetSubMenu(hRoot, i);
		if (hSub != NULL)
		{
			int sub_count = GetMenuItemCount(hSub);
			int j;
			for (j = 0; j < sub_count; j++)
			{
				if (GetMenuItemID(hSub, j) == 40090) // CMD_TRAFFIC
				{
					InsertMenuW(hSub, j + 1, MF_BYPOSITION | MF_STRING | MF_ENABLED,
						CMD_VPNGATE_LIST, L"VPN Gate Public &Relay Servers...");
					goto ADD_TOP_LEVEL;
				}
			}
		}
	}
ADD_TOP_LEVEL:
	// Also place a visible direct command right on the top menu bar
	AppendMenuW(hRoot, MF_STRING | MF_ENABLED, CMD_VPNGATE_LIST, L"&VPN Gate Relays");
}

#endif // OS_WIN32
