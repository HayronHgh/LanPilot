// A stable GUI-subsystem entry point. Payload updates never rename this file
// or its bootstrap directory. No shell text, peer data or arbitrary script path.
//
// Default (and --tray, the sign-in Run key): the unchanged startup check
// (bootstrap -CheckOnly: recovery and integrity) runs first; only when it
// passes does this start <own directory>\runtime\rwn-viewer.exe with the fixed
// argument --app or --tray (the one LanPilot window). --maintenance,
// --check-startup and an explicit --connection keep the PowerShell bootstrap
// (--connection tls is the app's Mac connect: Start-LanPilot.ps1 -Connection tls).
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include "ui/strings.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
// Why the app could not open: the message (from the kit's strings) and the
// exit code a quiet (--tray) launch returns instead of showing it.
struct LaunchFailure {
    rwn::ui::Str message;
    int code;
};
std::wstring launcher_text(const rwn::ui::Str key) {
    const auto& entry=rwn::ui::string_table[static_cast<std::size_t>(key)];
    return std::wstring(rwn::ui::is_traditional_chinese(static_cast<std::uint16_t>(GetUserDefaultUILanguage()))
        ?entry.zh_tw:entry.en);
}
// The reason a failed -CheckOnly recorded (Start-LanPilotBootstrap.ps1).
LaunchFailure check_failure(const std::filesystem::path& status) {
    std::ifstream file(status,std::ios::binary);
    std::string text(4096,'\0');
    file.read(text.data(),static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<std::size_t>(file.gcount()));
    if(text.find("\"ready\":false")!=std::string::npos && text.find("\"reason\":\"runtime_missing\"")!=std::string::npos)
        return {rwn::ui::Str::launch_runtime_missing,ERROR_PRODUCT_UNINSTALLED};
    return {rwn::ui::Str::launch_check_failed,ERROR_INSTALL_FAILURE};
}
std::wstring quote(const std::wstring& value) {
    std::wstring result=L"\"";std::size_t slashes{};
    for(const auto ch:value){
        if(ch==L'\\'){++slashes;continue;}
        result.append(ch==L'\"'?slashes*2+1:slashes,L'\\');slashes=0;result+=ch;
    }
    result.append(slashes*2,L'\\');return result+L'\"';
}
bool local_path(const std::wstring& value) {
    if(value.size()<3 || value.size()>16000 || value[1]!=L':' ||
       (value[2]!=L'\\' && value[2]!=L'/') ||
       !((value[0]>=L'A'&&value[0]<=L'Z')||(value[0]>=L'a'&&value[0]<=L'z')))return false;
    for(std::size_t i=2;i<value.size();++i)
        if(value[i]<L' ' || value[i]==L'\"' || value[i]==L':')return false;
    return true;
}
bool unlinked_file(std::filesystem::path path) {
    const auto first=GetFileAttributesW(path.c_str());
    if(first==INVALID_FILE_ATTRIBUTES || (first&FILE_ATTRIBUTE_DIRECTORY))return false;
    while(!path.empty()){
        const auto attributes=GetFileAttributesW(path.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
        const auto parent=path.parent_path();if(parent==path)break;path=parent;
    }
    return true;
}
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int) {
    bool quiet{};
    try {
        int argc{};auto** argv=CommandLineToArgvW(GetCommandLineW(),&argc);
        if(!argv)return ERROR_INVALID_PARAMETER;
        bool check{},maintenance{},tray{},data_seen{},connection_seen{},diagnostics{};
        std::wstring data,connection=L"configure";
        bool valid=true;
        for(int i=1;i<argc;++i){
            const std::wstring flag(argv[i]);
            if(flag==L"--check-startup" && !check){check=true;quiet=true;}
            else if(flag==L"--maintenance" && !maintenance){maintenance=true;quiet=true;}
            else if(flag==L"--tray" && !tray){tray=true;quiet=true;}
            else if(flag==L"--data-root" && !data_seen && i+1<argc){data=argv[++i];data_seen=true;}
            else if(flag==L"--connection" && !connection_seen && i+1<argc){connection=argv[++i];connection_seen=true;}
            // Final fix wave M9: the Mac row's 診斷 opens the TLS form with its
            // Diagnostics without connecting (only with --connection tls).
            else if(flag==L"--diagnostics" && !diagnostics)diagnostics=true;
            else valid=false;
        }
        LocalFree(argv);
        if(!valid || (check&&maintenance) || (tray&&(check||maintenance||connection_seen)) ||
           (connection!=L"configure"&&connection!=L"ssh"&&connection!=L"tls") ||
           (diagnostics&&(!connection_seen||connection!=L"tls")))return ERROR_INVALID_PARAMETER;
        if(data.empty()){
            PWSTR known{};
            if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,KF_FLAG_DEFAULT,nullptr,&known)))return ERROR_PATH_NOT_FOUND;
            data=std::wstring(known)+L"\\LanPilot";CoTaskMemFree(known);
        }
        if(!local_path(data))return ERROR_INVALID_PARAMETER;
        std::vector<wchar_t> module(32768);
        const auto length=GetModuleFileNameW(nullptr,module.data(),static_cast<DWORD>(module.size()));
        if(!length || length>=module.size())return ERROR_BAD_PATHNAME;
        const auto root=std::filesystem::path(std::wstring(module.data(),length)).parent_path();
        if(root.filename()!=L"LanPilot" || !local_path(root.wstring()))return ERROR_BAD_PATHNAME;
        const auto script=root/L"bootstrap"/L"Start-LanPilotBootstrap.ps1";
        if(!unlinked_file(script))throw std::runtime_error("bootstrap unavailable");
        wchar_t system[MAX_PATH]{};
        if(!GetSystemDirectoryW(system,MAX_PATH))return ERROR_PATH_NOT_FOUND;
        const auto host=std::wstring(system)+L"\\WindowsPowerShell\\v1.0\\powershell.exe";
        auto command=quote(host)+L" -NoProfile -STA -ExecutionPolicy Bypass -File "+quote(script.wstring())+
            L" -DataRoot "+quote(data)+L" -Connection "+quote(connection);
        // The app opens only after the same check --check-startup runs.
        const bool app=!check && !maintenance && !connection_seen;
        if(check || app)command+=L" -CheckOnly";
        if(maintenance)command+=L" -Maintenance";
        if(diagnostics)command+=L" -Diagnostics";
        STARTUPINFOW startup{};startup.cb=sizeof(startup);
        // CREATE_NO_WINDOW hides the console. SW_HIDE also suppresses the first
        // WinForms dialog, so reserve that flag for noninteractive operations.
        if(quiet || app){startup.dwFlags=STARTF_USESHOWWINDOW;startup.wShowWindow=SW_HIDE;}
        PROCESS_INFORMATION process{};
        HANDLE job{};
        if(maintenance){
            job=CreateJobObjectW(nullptr,nullptr);
            if(!job)return static_cast<int>(GetLastError());
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))){
                const auto error=GetLastError();CloseHandle(job);return static_cast<int>(error);
            }
        }
        if(!CreateProcessW(host.c_str(),command.data(),nullptr,nullptr,FALSE,
            CREATE_NO_WINDOW|(maintenance?CREATE_SUSPENDED:0),nullptr,root.c_str(),&startup,&process)){
            if(job)CloseHandle(job);
            throw std::runtime_error("start bootstrap failed");
        }
        if(maintenance && (!AssignProcessToJobObject(job,process.hProcess) ||
            ResumeThread(process.hThread)==static_cast<DWORD>(-1))){
            const auto error=GetLastError();TerminateProcess(process.hProcess,error);
            CloseHandle(process.hThread);CloseHandle(process.hProcess);CloseHandle(job);return static_cast<int>(error);
        }
        CloseHandle(process.hThread);
        const auto wait=WaitForSingleObject(process.hProcess,maintenance?170000:INFINITE);
        DWORD result=ERROR_TIMEOUT;
        if(wait==WAIT_OBJECT_0){if(!GetExitCodeProcess(process.hProcess,&result))result=GetLastError();}
        else if(job)TerminateJobObject(job,ERROR_TIMEOUT);
        CloseHandle(process.hProcess);if(job)CloseHandle(job);
        if(!app)return static_cast<int>(result);
        if(result!=0)throw check_failure(std::filesystem::path(data)/L"maintenance"/L"startup-status.json");
        const auto runtime=root/L"runtime";
        const auto viewer=runtime/L"rwn-viewer.exe";
        if(!unlinked_file(viewer))throw LaunchFailure{rwn::ui::Str::launch_runtime_missing,ERROR_PRODUCT_UNINSTALLED};
        auto app_command=quote(viewer.wstring())+(tray?L" --tray":L" --app");
        // The app gets the same validated settings root (it hands it on to
        // LanPilot.exe --connection tls); nothing else is forwarded.
        if(data_seen)app_command+=L" --data-root "+quote(data);
        // No STARTF_USESHOWWINDOW: the app decides itself whether it shows.
        STARTUPINFOW app_startup{};app_startup.cb=sizeof(app_startup);
        PROCESS_INFORMATION app_process{};
        if(!CreateProcessW(viewer.c_str(),app_command.data(),nullptr,nullptr,FALSE,0,nullptr,runtime.c_str(),
            &app_startup,&app_process))throw std::runtime_error("start app failed");
        // A second app instance passes the foreground on to the running window.
        AllowSetForegroundWindow(app_process.dwProcessId);
        CloseHandle(app_process.hThread);CloseHandle(app_process.hProcess);
        return 0;
    }catch(const LaunchFailure& failure){
        if(!quiet)MessageBoxW(nullptr,launcher_text(failure.message).c_str(),launcher_text(rwn::ui::Str::app_title).c_str(),MB_OK|MB_ICONERROR);
        return failure.code;
    }catch(...){
        if(!quiet)MessageBoxW(nullptr,launcher_text(rwn::ui::Str::launch_bootstrap_missing).c_str(),launcher_text(rwn::ui::Str::app_title).c_str(),MB_OK|MB_ICONERROR);
        return ERROR_FILE_NOT_FOUND;
    }
}
