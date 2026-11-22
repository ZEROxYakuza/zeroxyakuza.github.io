---
title: "API Hooking"
date: 2026-11-21 18:00:00 +0200
description: "API Hooking."
---

## 1. API Hooking: Introducción

El API Hooking es una técnica que permite interceptar llamadas a funciones de una aplicación o del sistema operativo para observarlas, modificarlas o controlar su comportamiento.

Aunque suele asociarse con malware y técnicas de evasión, también es un mecanismo fundamental en herramientas defensivas, especialmente en los EDR (Endpoint Detection and Response).

Vamos a estudiarlo desde ambas perspectivas, centrándonos principalmente en Windows.

---

### 1.1 ¿Qué es exactamente?

Imagina que un proceso quiere ejecutar la función CreateFileW de Windows para abrir un archivo.

<img width="772" height="393" alt="imagen" src="https://github.com/user-attachments/assets/855c52db-b764-46a2-adec-aa304037dd55" />

Con API Hooking podemos interceptar esa llamada y ejecutar código propio antes de que llegue a su implementación original.

El flujo pasa a ser:

<img width="774" height="386" alt="imagen" src="https://github.com/user-attachments/assets/c88acf72-fd0d-47ba-b024-872d53c2596f" />

API Hooking no significa necesariamente modificar el comportamiento. Un hook también puede limitarse a observar una llamada y dejar que continúe sin alteraciones.

---

### 1.2 Principales tipos de API Hooking

Existen diferentes técnicas de hooking. Es importante diferenciarlas porque no todas operan en el mismo nivel.

---

#### 1.2.1 Inline Hooking (Detour Hooking)
Es una de las técnicas más conocidas.

Consiste en modificar las instrucciones iniciales de una función para redirigir su ejecución hacia otra dirección de memoria.

Por ejemplo, imaginemos que tenemos esta función:

```c
BOOL WINAPI CreateFileW(...) {
    // Implementación original
}
```

Sus primeras instrucciones podrían representarse de manera simplificada así:

```c
CreateFileW:
    mov r10, rcx
    mov eax, 0x1234
    test rax, rax
    ...
```

Un hook inline sustituye parte de esas instrucciones por un salto hacia nuestra función:

```c
CreateFileW:
    jmp MyHook
    ; instrucciones originales modificadas
```

Cuando otro componente llama a `CreateFileW`, termina ejecutando `MyHook`.

Aquí aparece el concepto de "trampoline".

El "trampoline" contiene las instrucciones originales que se han sobrescrito y permite continuar la ejecución en la dirección correcta.

El flujo sería:
1. La aplicación llama a CreateFileW.
2. El salto inicial redirige a MyHook.
3. MyHook realiza sus comprobaciones.
4. Llama al trampoline.
5. El trampoline ejecuta las instrucciones originales y continúa en la función original.

---

#### 1.2.2 IAT Hooking (Import Address Table)

Windows utiliza la Import Address Table para resolver las funciones importadas por un módulo PE.

Cuando un ejecutable importa CreateFileW, el "loader" de Windows resuelve su dirección y la almacena en la IAT del módulo correspondiente.

El hooking consiste en modificar esa entrada para que apunte a nuestra función.

Cuando el módulo realiza la llamada mediante esa entrada, se ejecuta nuestro hook.

**Limitación:** afecta a las llamadas que utilizan esa entrada de la IAT. No intercepta necesariamente todas las llamadas a la función dentro del proceso.

---

## 2. API Hooking desde el punto de vista ofensivo

En el ámbito ofensivo, el hooking puede utilizarse para modificar o controlar el comportamiento de procesos y aplicaciones.

Algunos escenarios habituales:

1. Evasión de mecanismos de seguridad

Un malware puede interceptar determinadas funciones para manipular lo que otras herramientas observan o para alterar el comportamiento de ciertas operaciones.

2. Manipulación de llamadas

Puede modificar parámetros de una función antes de invocar la implementación original.

3. Intercepción de credenciales o información sensible

Un proceso malicioso puede interceptar funciones relacionadas con operaciones de autenticación o manejo de información para observar datos que pasan por ellas.

4. Manipulación de resultados

Puede alterar valores de retorno para hacer que una operación parezca haber tenido éxito o fracaso.

5. Instrumentación de procesos

En investigación de malware, el hooking también puede utilizarse para monitorizar el comportamiento de una aplicación.

No obstante, hay que distinguir entre API Hooking y técnicas de evasión como Direct Syscalls o Indirect Syscalls. 

---

## 3. API Hooking desde el punto de vista defensivo: EDR

Esta es una de las aplicaciones más importantes del concepto.

Los EDR utilizan técnicas de instrumentación e interceptación para monitorizar la actividad de los procesos y detectar comportamientos sospechosos.

No todos los EDR implementan sus mecanismos de visibilidad de la misma manera, pero el hooking en user mode es una de las técnicas que pueden emplear.

<img width="1115" height="670" alt="imagen" src="https://github.com/user-attachments/assets/93cc6711-38dd-4868-bb08-be14cbceda08" />

---

## 4. API Unhooking

El «unhooking» de APIs es una técnica mediante la cual se sobrescriben los hooks instalados por un producto de seguridad. Esto puede implicar restaurar los punteros originales de las funciones en el caso del IAT Hooking, o restaurar las instrucciones originales de las funciones en el caso del Inline Hooking.

Dado que el Inline Hooking es más habitual que el IAT Hooking, vamos a ver un ejemplo de cómo llevarlo a cabo.

Como varias funciones de ntdll.dll pueden tener hooks instalados, resulta más sencillo sustituir por completo todo el código ejecutable en memoria, en lugar de tratar cada función individualmente.

Los pasos generales son los siguientes:
1. Leer desde disco una copia limpia de ntdll.dll.
2. Obtener la dirección base de ntdll.dll que tiene los hooks instalados en memoria.
3. Localizar su sección .text.
4. Modificar los permisos de memoria de la región .text para permitir la escritura.
5. Copiar la sección .text de la versión limpia sobre la versión que contiene los hooks.
6. Restaurar los permisos de memoria originales de la sección .text.
7. Vaciar la caché de instrucciones (Flush Instruction Cache).
8. Cerrar los identificadores (handles) abiertos.

**IMPORTANTE:** Un posible inconveniente de esta técnica es que utiliza APIs de *user mode* como `CreateFile`, `MapViewOfFile` y `VirtualProtect`. Dado que estas funciones también podrían tener hooks instalados, un producto de seguridad podría detectar que estamos leyendo `ntdll.dll` desde disco con el propósito de eliminar dichos hooks (*unhooking*).
