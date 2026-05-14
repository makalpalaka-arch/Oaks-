#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <Psapi.h>
#include <TlHelp32.h>
#include <detours.h>
#include <memory>

// Enhanced injection techniques
namespace Injection {
    // Method 1: Classic DLL Injection
    bool ClassicDLLInjection(DWORD processId, const char* dllPath) {
        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
        if (!hProcess) return false;
        
        // Allocate memory in target process
        LPVOID pDllPath = VirtualAllocEx(hProcess, NULL, strlen(dllPath) + 1, MEM_COMMIT, PAGE_READWRITE);
        if (!pDllPath) {
            CloseHandle(hProcess);
            return false;
        }
        
        // Write DLL path to target process
        if (!WriteProcessMemory(hProcess, pDllPath, dllPath, strlen(dllPath) + 1, NULL)) {
            VirtualFreeEx(hProcess, pDllPath, 0, MEM_RELEASE);
            CloseHandle(hProcess);
            return false;
        }
        
        // Get LoadLibraryA address
        HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
        FARPROC pLoadLibraryA = GetProcAddress(hKernel32, "LoadLibraryA");
        
        // Create remote thread
        HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, 
                                          (LPTHREAD_START_ROUTINE)pLoadLibraryA, 
                                          pDllPath, 0, NULL);
        if (!hThread) {
            VirtualFreeEx(hProcess, pDllPath, 0, MEM_RELEASE);
            CloseHandle(hProcess);
            return false;
        }
        
        // Wait for injection to complete
        WaitForSingleObject(hThread, INFINITE);
        
        // Clean up
        VirtualFreeEx(hProcess, pDllPath, 0, MEM_RELEASE);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        
        return true;
    }
    
    // Method 2: Manual Mapping (Advanced)
    bool ManualMap(DWORD processId, const char* dllPath) {
        HANDLE hFile = CreateFileA(dllPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        
        DWORD fileSize = GetFileSize(hFile, NULL);
        std::vector<BYTE> fileData(fileSize);
        DWORD bytesRead;
        
        if (!ReadFile(hFile, fileData.data(), fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
            CloseHandle(hFile);
            return false;
        }
        CloseHandle(hFile);
        
        // Parse PE headers
        PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)fileData.data();
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) return false;
        
        PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)(fileData.data() + pDosHeader->e_lfanew);
        if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE) return false;
        
        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
        if (!hProcess) return false;
        
        // Allocate memory in target process
        LPVOID pImageBase = VirtualAllocEx(hProcess, NULL, pNtHeaders->OptionalHeader.SizeOfImage, 
                                         MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!pImageBase) {
            CloseHandle(hProcess);
            return false;
        }
        
        // Write headers
        if (!WriteProcessMemory(hProcess, pImageBase, fileData.data(), pNtHeaders->OptionalHeader.SizeOfHeaders, NULL)) {
            VirtualFreeEx(hProcess, pImageBase, 0, MEM_RELEASE);
            CloseHandle(hProcess);
            return false;
        }
        
        // Write sections
        PIMAGE_SECTION_HEADER pSectionHeader = IMAGE_FIRST_SECTION(pNtHeaders);
        for (WORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++) {
            if (pSectionHeader->SizeOfRawData > 0) {
                WriteProcessMemory(hProcess, (LPVOID)((uintptr_t)pImageBase + pSectionHeader->VirtualAddress), 
                                 fileData.data() + pSectionHeader->PointerToRawData, 
                                 pSectionHeader->SizeOfRawData, NULL);
            }
            pSectionHeader++;
        }
        
        // Process relocations
        if (pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size > 0) {
            PIMAGE_BASE_RELOCATION pReloc = (PIMAGE_BASE_RELOCATION)(fileData.data() + 
                pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            
            UINT_PTR delta = (UINT_PTR)pImageBase - pNtHeaders->OptionalHeader.ImageBase;
            while (pReloc->VirtualAddress != 0) {
                UINT8* pRelocData = (UINT8*)pReloc + sizeof(IMAGE_BASE_RELOCATION);
                UINT32 count = (pReloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                
                for (UINT32 i = 0; i < count; i++) {
                    WORD relocData = ((WORD*)pRelocData)[i];
                    if (relocData >> 12 == IMAGE_REL_BASED_HIGHLOW) {
                        UINT32* pPatch = (UINT32*)((UINT_PTR)pImageBase + pReloc->VirtualAddress + (relocData & 0xFFF));
                        DWORD oldProtect;
                        VirtualProtectEx(hProcess, pPatch, sizeof(UINT32), PAGE_EXECUTE_READWRITE, &oldProtect);
                        WriteProcessMemory(hProcess, pPatch, &delta, sizeof(UINT32), NULL);
                        VirtualProtectEx(hProcess, pPatch, sizeof(UINT32), oldProtect, &oldProtect);
                    }
                }
                pReloc = (PIMAGE_BASE_RELOCATION)((UINT_PTR)pReloc + pReloc->SizeOfBlock);
            }
        }
        
        // Process imports
        if (pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size > 0) {
            PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(fileData.data() + 
                pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
            
            while (pImportDesc->Name != 0) {
                char* dllName = (char*)(fileData.data() + pImportDesc->Name);
                HMODULE hDll = LoadLibraryA(dllName);
                
                UINT_PTR* pThunk = (UINT_PTR*)((UINT_PTR)pImageBase + pImportDesc->FirstThunk);
                UINT_PTR* pOriginalThunk = (UINT_PTR*)((UINT_PTR)pImageBase + pImportDesc->OriginalFirstThunk);
                
                while (*pOriginalThunk != 0) {
                    if (IMAGE_SNAP_BY_ORDINAL(*pOriginalThunk)) {
                        *pThunk = (UINT_PTR)GetProcAddress(hDll, (LPCSTR)IMAGE_ORDINAL(*pOriginalThunk));
                    } else {
                        PIMAGE_IMPORT_BY_NAME pImportName = (PIMAGE_IMPORT_BY_NAME)(fileData.data() + *pOriginalThunk);
                        *pThunk = (UINT_PTR)GetProcAddress(hDll, pImportName->Name);
                    }
                    pThunk++;
                    pOriginalThunk++;
                }
                pImportDesc++;
            }
        }
        
        // Execute entry point
        DWORD entryPoint = (DWORD)((UINT_PTR)pImageBase + pNtHeaders->OptionalHeader.AddressOfEntryPoint);
        HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)entryPoint, pImageBase, 0, NULL);
        if (hThread) {
            WaitForSingleObject(hThread, INFINITE);
            CloseHandle(hThread);
        }
        
        CloseHandle(hProcess);
        return true;
    }
    
    // Method 3: Thread Hijacking (Stealth)
    bool ThreadHijacking(DWORD processId, const char* dllPath) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;
        
        THREADENTRY32 te32;
        te32.dwSize = sizeof(THREADENTRY32);
        HANDLE hThread = NULL;
        DWORD threadId = 0;
        
        if (Thread32First(hSnapshot, &te32)) {
            do {
                if (te32.th32OwnerProcessID == processId) {
                    hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te32.th32ThreadID);
                    if (hThread) {
                        threadId = te32.th32ThreadID;
                        break;
                    }
                }
            } while (Thread32Next(hSnapshot, &te32));
        }
        
        CloseHandle(h