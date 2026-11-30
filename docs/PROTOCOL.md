# Протокол, защищённый канал и вход

[Эксплуатация](OPERATIONS.md) · [Порядок файловых операций и форматы](VERSIONED_TRANSFERS.md)

## Фрейминг поверх TCP

```text
offset     0                        4          5
bytes      [u32 length, big-endian] [u8 type]  [payload, length - 1]
wire size  4 + length
```

Поле `length` включает команду. Кодек допускает значения от 1 до 16 МиБ включительно. `protocol_parse_frame` возвращает число потреблённых байт, 0 при неполном кадре и отрицательное значение при ошибке формата. `frame.payload` ссылается внутрь входного буфера. Обработчик должен употребить данные до сдвига или перераспределения буфера. `protocol_pack_frame` возвращает отдельную аллокацию, которую передающий код удерживает до завершения `uv_write`. [Кодек](../common/src/protocol.c), [интерфейс](../common/include/protocol.h).

Оба обработчика начинают расчёт ёмкости с 16 КиБ и увеличивают её до размера, достаточного для запроса libuv. Верхняя граница составляет 64 МиБ. Один TCP callback может принести часть кадра или несколько кадров, поэтому обработчики разбирают всё доступное и оставляют остаток. При заполненной очереди PUT сервер приостанавливает разбор и TCP-чтение. Во время финализации PUT следующие кадры ждут в буфере. [Сервер](../server/src/network/session.c), [клиент](../client/src/client.c).

```mermaid
flowchart LR
    TCP["Байты TCP"] --> Buffer["Буфер приёма"]
    Buffer --> Parse{"protocol_parse_frame"}
    Parse -->|0| Buffer
    Parse -->|отрицательное значение| Close["Закрытие TCP"]
    Parse -->|длина кадра| Auth{"Защищённая команда"}
    Auth -->|да| Pull["secretstream pull и проверка тега"]
    Pull -->|успех| Dispatch["Диспетчер и проверки состояния"]
    Pull -->|ошибка| Close
    Auth -->|нет| Dispatch
    Dispatch --> Consume["Сдвиг на длину кадра"]
    Consume --> Buffer
```

## Установление соединения

```mermaid
sequenceDiagram
    participant C as Клиент
    participant S as Сервер
    C->>C: Загрузить закреплённый ключ для IPv4 и порта
    C->>S: TCP connect
    C->>S: HELLO, случайный nonce и списки предпочтений
    S->>S: Выбрать профиль и создать одноразовую пару KEM
    S-->>C: PQC_PUBLIC_KEY, профиль, открытый ключ KEM и подпись
    C->>C: Проверить подпись, выбор и длины, выполнить encaps
    C->>S: PQC_CIPHERTEXT и заголовок client control stream
    S->>S: Выполнить decaps и вывести ключи по назначению
    S-->>C: READY, заголовок server control stream и Finished
    C->>C: Проверить Finished и настроить приём
    opt password или password+key
        C->>S: PAKE_HELLO, метод, имя и доля X
        S-->>C: PAKE_RESPONSE, доля Y
    end
    C->>S: AUTH с полями выбранного метода
    S-->>C: AUTH_ACK после всех проверок
```

Сервер перебирает предложения клиента в заданном им порядке, учитывает собственную политику и доступность реализации. В коде закреплены профили `ML-KEM-512` (1), `ML-KEM-768` (2), `Kyber512` (3), `Kyber768` (4). Доступность KEM зависит от сборки liboqs. Реализованный управляющий шифр — `xchacha20poly1305` через libsodium secretstream. [Выбор на сервере](../server/src/network/session.c), [профили, transcript и вывод ключей](../common/src/handshake.c).

Подпись Ed25519 охватывает transcript с хешем байтов HELLO и байтами выбора до подписи. Из секрета KEM и transcript выводятся отдельные 32-байтовые значения для клиентского control stream, серверного control stream, серверного Finished и контекста клиентского AUTH. Finished связывает хеш payload `PQC_CIPHERTEXT` с серверным заголовком потока. Клиент проверяет Finished перед первым кадром входа. Размеры KEM-полей определяет выбранный алгоритм. В коде хеши transcript и Finished используют 32-байтовый результат BLAKE2b. Transcript включает строку домена с завершающим NUL, хеш HELLO и хеш selection. Параметр назначения для производных значений задан перечислением `nasfs_handshake_key_purpose_t`. [Кодек handshake](../common/src/handshake.c), [обработчики](../client/src/client.c).

После handshake команды входа и управляющие кадры файловых операций проходят через secretstream. Байт команды передаётся как associated data и проверяется вместе с payload. Приём ожидает тег `TAG_MESSAGE`. Сервер посылает `ERROR` открытым при несовместимом handshake и защищённым после установки канала. `PUT_DATA`, `GET_DATA`, `PUT_PARITY` и `GET_REPAIR_DATA` передаются вне secretstream. Внешний тип и длина кадра видны на транспорте.

## Кадры рукопожатия и входа

Поля в таблице описаны до применения secretstream. `u16be`, `u32be` и `u64be` обозначают целые числа в сетевом порядке.

| Код | Команда | Направление | Payload и применение |
| --- | --- | --- | --- |
| `0x05` | `HELLO` | C → S | 32 байта nonce, две длины u16be, CSV KEM и CSV шифров |
| `0x02` | `PQC_PUBLIC_KEY` | S → C | Две длины u16be, имя KEM и шифра, публичный ключ KEM, байт профиля, подпись Ed25519 (64 байта) |
| `0x03` | `PQC_CIPHERTEXT` | C → S | Шифротекст KEM и 24-байтовый заголовок клиентского secretstream |
| `0x06` | `READY` | S → C | 24-байтовый заголовок серверного secretstream и 32 байта Finished |
| `0x10` | `AUTH` | C → S | Шесть полей с префиксами u32be, см. ниже |
| `0x11` | `AUTH_ACK` | S → C | Пустой payload. Соединение допущено к файловым операциям |
| `0x1A` | `PAKE_HELLO` | C → S | Длина метода u8, длина имени u8, метод, имя, 32-байтовая доля X |
| `0x1B` | `PAKE_RESPONSE` | S → C | 32-байтовая доля Y |
| `0xFF` | `ERROR` | S → C | Текст причины, обработчик клиента завершает соединение |

Порядок и направления проверены по [перечислению](../common/include/protocol.h), [серверному диспетчеру](../server/src/network/session.c) и [клиентскому обработчику](../client/src/client.c).

## AUTH и состояние сервера

Поля `AUTH` идут в порядке `method, username, pake_proof, sig_algorithm, public_key, signature`. Каждое начинается с длины u32be. Строковые поля передаются без NUL. Неиспользуемое поле имеет нулевую длину. `pake_proof` содержит 32 сырых байта. [Кодек](../common/src/auth.c).

| Метод | Обязательные проверки |
| --- | --- |
| `password` | Сервер проверяет доказательство SPAKE2 на Ristretto255. |
| `publickey` | Сервер проверяет допустимость алгоритма, присутствие публичного ключа в `AuthorizedKeysFile` и подпись. |
| `password+key` | Сервер проверяет доказательство SPAKE2 и подпись разрешённым ключом до отправки `AUTH_ACK`. |

Сервер принимает один `PAKE_HELLO` после `READY` для разрешённого парольного метода при непустом `AuthPassword`. Он фиксирует метод и непустое имя пользователя длиной до 255 байт. В `AUTH` оба поля должны совпадать с началом обмена. Для `publickey` после `READY` сразу следует `AUTH`.

Доказательство SPAKE2 вычисляется с BLAKE2b-256, ключом служит общий ключ SPAKE2. Сообщение для доказательства состоит из строк `NASFS-AUTH-v1`, метода и имени с NUL после каждой, затем из 32-байтового контекста AUTH и долей X и Y в этом порядке. Для подписи используется то же кодирование до конца контекста AUTH. [SPAKE2](../common/src/pake.c), [кодирование сообщения](../common/src/auth.c), [проверки сервера](../server/src/network/session.c).

```mermaid
stateDiagram-v2
    [*] --> NEW: uv_accept
    NEW --> HANDSHAKE: HELLO
    HANDSHAKE --> AUTHENTICATING: KEM и READY
    AUTHENTICATING --> AUTHENTICATING: PAKE_HELLO и PAKE_RESPONSE для парольных методов
    AUTHENTICATING --> AUTHENTICATED: AUTH и AUTH_ACK
    AUTHENTICATED --> RECEIVING_FILE: PUT_REQ
    AUTHENTICATED --> SENDING_FILE: GET_REQ
    RECEIVING_FILE --> AUTHENTICATED: PUT_RESULT или отказ открытия
    SENDING_FILE --> AUTHENTICATED: GET_DONE или отказ открытия
    NEW --> ERROR: закрытие
    HANDSHAKE --> ERROR: закрытие
    AUTHENTICATING --> ERROR: закрытие
    AUTHENTICATED --> ERROR: закрытие
    RECEIVING_FILE --> ERROR: закрытие
    SENDING_FILE --> ERROR: закрытие
    ERROR --> [*]: TCP закрыт и файловые callbacks завершены
```

Операции проверяют состояние сессии и наличие активного fd. При неверном порядке, ошибке secretstream, неизвестной команде, обрыве TCP или истечении таймера сервер может закрыть сессию сразу. Сообщение `ERROR` используется на части путей. При запуске таймер сервера с секундным шагом проверяет простой по `ClientTimeout`, а CLI обслуживает свой 30-секундный таймаут. [Структура и состояния](../server/include/network/session.h), [серверный таймер](../server/src/main.c), [таймер и обработка ошибок клиента](../client/src/client.c).
