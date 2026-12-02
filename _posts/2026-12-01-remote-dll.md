---
title: "Remote Process DLL Injection"
date: 2026-12-01 18:00:00 +0200
description: "Inyección remota de DLL"
---

<div align="center">
  <img width="931" height="386" alt="image" src="https://github.com/user-attachments/assets/228d2723-d0ce-411f-98d9-7f662a6d09d6" />
</div>


## 1. ¿En qué consiste una inyección remota?

Remote process injection es una técnica en la que un proceso (el inyector) escribe código arbitrario (ya sea una librería dinámica como una DLL o código máquina 
puro) dentro del espacio de direcciones virtual de otro proceso legítimo en ejecución (el proceso objetivo) y fuerza su ejecución en ese contexto.
El objetivo principal suele ser operar con los privilegios, permisos de red y contexto de confianza del proceso anfitrión (por ejemplo, explorer.exe o un navegador), 
evitando crear un proceso nuevo que sea fácilmente detectable.

Vale, pues ya tenemos la definición de manual, ¿ahora qué? Pues ahora vamos a verlo detenidamente...

---

## 2. Snapshot de Procesos

Antes de inyectar un DLL en un proceso, debemos elegir qué proceso usar como objetivo. Empezaremos llamando a la función [CreateToolhelp32Snapshot
](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot) , la cual tiene la siguiente estructura:

```c
HANDLE CreateToolhelp32Snapshot(
  [in] DWORD dwFlags,
  [in] DWORD th32ProcessID
);
```

Vemos dos argumentos, empecemos definiendo el primero. `dwFlags` puede contener diferentes valores, cada uno instrumentará a qué se le quiere hacer la snapshot.

<img width="1195" height="613" alt="image" src="https://github.com/user-attachments/assets/bc8e9b30-53f4-436b-a592-17fbb96b23db" />

Principalmente nos interesa el valor 0x00000002 (TH32CS_SNAPPROCESS) , que enumerará todos los procesos en el sistema. Respecto a `th32ProcessID` , este hace referencia al PID del proceso. 
Como vamos a hacer una snapshot de todos los procesos, le pondremos de valor `0` , aunque es indiferente ya que el valor de este parámetro será ignorado al haber usado `TH32CS_SNAPPROCESS`.


Ahora empezaremos con la creación de una función que nos proporcione un "handle" a un proceso remoto, e iremos ampliándola conforme avance el post:

```c
BOOL GetRemoteProcess(IN LPWSTR szProcessName, OUT DWORD* dwProcessId, OUT OPTIONAL HANDLE* hProcess) 
{
	HANDLE			hSnapShot		= NULL;
	PROCESSENTRY32	ProcEntry		= { .dwSize = sizeof(PROCESSENTRY32) };

	*dwProcessId = 0x00;
	if (hProcess) *hProcess = NULL;

	if ((hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL)) == INVALID_HANDLE_VALUE) 
	{
		printf("[!] CreateToolhelp32Snapshot Ha fallado con el error: %ld \n", GetLastError());
		goto _END_FUNCTION;
	}

...
...
...

_END_FUNCTION:
	if (hSnapShot != NULL)
		CloseHandle(hSnapShot);
	if (*dwProcessId == 0)	
		return FALSE;
	if (hProcess && *hProcess == NULL)
		return FALSE;
	return TRUE;
}
```

¿Aquí podemos observar algo nuevo no? ¿Qué es eso de `PROCESSENTRY32`? Pues podemos ver que no lo hemos utilizado de momento en la función, pero sí que lo he declarado e inicializado.
Pues bueno, [PROCESSENTRY32](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/ns-tlhelp32-processentry32) es una estructura que nos dará información sobre cada
proceso de la snapshot.

```c
typedef struct tagPROCESSENTRY32 {
  DWORD     dwSize;
  DWORD     cntUsage;
  DWORD     th32ProcessID;
  ULONG_PTR th32DefaultHeapID;
  DWORD     th32ModuleID;
  DWORD     cntThreads;
  DWORD     th32ParentProcessID;
  LONG      pcPriClassBase;
  DWORD     dwFlags;
  CHAR      szExeFile[MAX_PATH];
} PROCESSENTRY32;
```

Gracias a las funciones `Process32First` y `Process32Next` podremos (mediante un bucle do-while) encontrar el proceso objetivo, cuando se encuentre, se nos retornará su PID.
Posteriormente haremos uso de `OpenProcess` para abrir un handle al proceso con los permisos que se requieren.

```c
BOOL GetRemoteProcess(IN LPWSTR szProcessName, OUT DWORD* dwProcessId, OUT OPTIONAL HANDLE* hProcess) 
{
	HANDLE			hSnapShot		= NULL;
	PROCESSENTRY32	ProcEntry		= { .dwSize = sizeof(PROCESSENTRY32) };

	*dwProcessId = 0x00;
	if (hProcess) *hProcess = NULL;

	if ((hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, NULL)) == INVALID_HANDLE_VALUE) 
	{
		printf("[!] CreateToolhelp32Snapshot Ha fallado con el error: %ld \n", GetLastError());
		goto _END_FUNCTION;
	}

  if (!Process32First(hSnapShot, &ProcEntry)) 
  	{
  		printf("[!] Process32First Ha fallado con el error: %ld \n", GetLastError());
  		goto _END_OF_FUNCTION;
  	}
  
  	do 
  	{
  		if (lstrcmpiW(ProcEntry.szExeFile, szProcessName) == 0)
  		{

  			*dwProcessId = ProcEntry.th32ProcessID;
  

  			if (hProcess) 
  			{
  				if ((*hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcEntry.th32ProcessID)) == NULL)
  				{
  					printf("[!] OpenProcess Ha fallado con el error: %ld \n", GetLastError());
  				}
  			}
  
  			break;
  		}
  
  	} while (Process32Next(hSnapShot, &ProcEntry));

_END_FUNCTION:
	if (hSnapShot != NULL)
		CloseHandle(hSnapShot);
	if (*dwProcessId == 0)	
		return FALSE;
	if (hProcess && *hProcess == NULL)
		return FALSE;
	return TRUE;
}
```

---

## 3. DLL Injection

(En proceso de redacción...)
