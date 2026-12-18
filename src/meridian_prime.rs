// Импортируем конечный автомат сессии (Кавказские цитадели)
use crate::caucasus_citadels::{Event, Session, SessionState};
// Импортируем Zero-Copy парсер бинарного протокола (Верфи Альбиона)
use crate::albion_shipyards::parse_packet;
// Импортируем HEX-декодер и потоковый шифр XOR (Бункер Урал)
use crate::bunker_ural::{hex_to_bytes, xor_stream};

/// Единый строго типизированный справочник ошибок всего криптографического конвейера.
/// Заменяет разрозненные текстовые строки (`&'static str`), позволяя программе
/// программно различать причины сбоев и сохранять внутри «улики» (сбойные байты и длины).
#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Длина входной HEX-строки нечётная (один байт требует ровно 2 символа).
    InvalidHexLength,
    /// Попытка запустить потоковый шифр с пустым ключом (защита от деления на ноль).
    EmptyKey,
    /// Попытка отправить или принять данные в неподходящей фазе сессии (не `Established`).
    InvalidSessionState,
    InvalidPadding,
    /// Передано нулевое количество потоков для параллельного поиска.
    InvalidThreadCount,
    /// Ошибка аутентификации пакета
    AuthenticationFailed,
    /// В HEX-строке встретился символ вне `0-9`, `a-f`, `A-F`. Хранит сам сбойный ASCII-байт.
    InvalidHexChar(u8),
    /// Первый байт заголовка не совпадает с поддерживаемой версией протокола (`0x01`).
    UnsupportedVersion(u8),
    /// Второй байт заголовка содержит неизвестный код приказа.
    UnknownCommand(u8),
    /// Пришедший пакет короче минимального 4-байтового заголовка.
    PacketTooShort {
        actual: usize,
        min: usize,
    },
    /// Пришедший пакет слишком длинный.
    PacketTooLong {
        actual: usize,
        max: usize,
    },
    /// Длина полезной нагрузки в пакете не совпадает с длиной, заявленной в 2-байтовом поле заголовка.
    PayloadLengthMismatch {
        expected: usize,
        actual: usize,
    },
}

/// Реализация контракта `Display` учит Rust превращать внутренние варианты `CryptoError`
/// в понятный человеческий текст при выводе через `{}` или вызове `.to_string()`.
impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHexLength => write!(f, "Неправильная длина Хекса"),
            Self::EmptyKey => write!(f, "Пустой ключ"),
            Self::InvalidSessionState => write!(f, "Недопустимое состояние сессии"),
            Self::InvalidPadding => write!(f, "Недопустимое наполнение"),
            Self::InvalidThreadCount => write!(f, "Количество потоков должно быть больше нуля"),
            Self::AuthenticationFailed => write!(f, "Ошибка аутентификации пакета"),
            Self::InvalidHexChar(byte) => write!(f, "Недопустимый HEX-символ: {}", byte),
            Self::UnsupportedVersion(byte) => write!(f, "Неподдерживаемая версия: {}", byte),
            Self::UnknownCommand(byte) => write!(f, "Неизвестная команда: {}", byte),
            Self::PacketTooShort { actual, min } => {
                write!(f, "Пакет короче минимума: {} меньше {}", actual, min)
            }
            Self::PacketTooLong { actual, max } => {
                write!(f, "Пакет длиннее максимума: {} больше {}", actual, max)
            }
            Self::PayloadLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Не равна актуальной длине: {} не равно {}",
                    expected, actual
                )
            }
        }
    }
}

/// Маркерный трейт `std::error::Error` (требует `Debug` + `Display`).
/// Регистрирует `CryptoError` как официальную системную ошибку экосистемы Rust,
/// делая её совместимой с `Box<dyn Error>`, оператором `?` и внешними библиотеками.
impl std::error::Error for CryptoError {}

/// Главный конвейер приёма и расшифровки защищённой команды (4 эшелона обороны).
/// Принимает изменяемую ссылку на сессию и сырую HEX-строку из эфира,
/// возвращает вектор расшифрованных байтов приказа либо точную ошибку `CryptoError`.
pub fn process_encrypted_command(
    session: &mut Session,
    hex_packet: &str,
) -> Result<Vec<u8>, CryptoError> {
    // Эшелон 1 (Кавказ): проверяем, разрешена ли отправка данных в текущем состоянии сессии.
    // Если `transition` вернёт текстовую ошибку, `.map_err` переупакует её в `CryptoError`,
    // а оператор `?` мгновенно прервёт функцию и вернёт эту ошибку наружу.
    session
        .transition(Event::SendData)
        .map_err(|_| CryptoError::InvalidSessionState)?;

    // Эшелон 2 (Кавказ): извлекаем 4-байтовый сессионный ключ из состояния `Established`.
    // Все ветки `match` обязаны возвращать один тип (`[u8; 4]`), а ветка `_` использует
    // `return` (тип `!` / Never), чтобы аварийно выйти из всей функции целиком.
    let session_key = match session.state {
        SessionState::Established { session_key } => session_key,
        _ => return Err(CryptoError::InvalidSessionState),
    };

    // Эшелон 3 (Урал): переводим текстовый HEX-эфир в вектор сырых байтов `Vec<u8>`.
    // При нечётной длине или мусорном символе вернёт `InvalidHexLength` или `InvalidHexChar(u8)`.
    let raw = hex_to_bytes(hex_packet)?;

    // Эшелон 4.1 (Альбион): проверяем 4-байтовый заголовок, версию, код команды и длину груза.
    // Передаём срез `&raw` без копирования памяти (Zero-Copy).
    let packet = parse_packet(&raw)?;

    // Эшелон 4.2 (Урал): расшифровываем срез полезной нагрузки `packet.payload` ключом сессии.
    // Точка с запятой отсутствует: итоговый `Result<Vec<u8>, CryptoError>` возвращается из функции.
    xor_stream(packet.payload, &session_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn established_session(key: [u8; 4]) -> Session {
        let mut session = Session::new();
        session.state = SessionState::Established { session_key: key };
        session
    }

    #[test]
    fn test_process_valid_command() {
        let key = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut session = established_session(key);

        // Заголовок: версия 0x01, команда 0x02 (Fire), длина 0x0004
        // Груз: b"FIRE" [0x46, 0x49, 0x52, 0x45] ^ [0xAA, 0xBB, 0xCC, 0xDD] = [0xEC, 0xF2, 0x9E, 0x98]
        let hex_packet = "01020004ecf29e98";

        let result = process_encrypted_command(&mut session, hex_packet);
        assert_eq!(result, Ok(b"FIRE".to_vec()));
    }

    #[test]
    fn test_invalid_session_state() {
        // Новая сессия в состоянии Init не готова к передаче данных
        let mut session = Session::new();
        let result = process_encrypted_command(&mut session, "01020004ecf29e98");
        assert_eq!(result, Err(CryptoError::InvalidSessionState));
    }

    #[test]
    fn test_invalid_hex_length() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        // Нечётное количество символов (7 вместо 8)
        let result = process_encrypted_command(&mut session, "0102000");
        assert_eq!(result, Err(CryptoError::InvalidHexLength));
    }

    #[test]
    fn test_invalid_hex_char() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        let result = process_encrypted_command(&mut session, "01020001zz");
        assert_eq!(result, Err(CryptoError::InvalidHexChar(b'z')));
    }

    #[test]
    fn test_packet_too_short() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        // Всего 3 байта вместо минимальных 4
        let result = process_encrypted_command(&mut session, "010200");
        assert_eq!(
            result,
            Err(CryptoError::PacketTooShort { actual: 3, min: 4 })
        );
    }

    #[test]
    fn test_unsupported_version() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        // Версия 0x09 вместо 0x01
        let result = process_encrypted_command(&mut session, "09010000");
        assert_eq!(result, Err(CryptoError::UnsupportedVersion(0x09)));
    }

    #[test]
    fn test_unknown_command() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        // Команда 0xFF не существует
        let result = process_encrypted_command(&mut session, "01ff0000");
        assert_eq!(result, Err(CryptoError::UnknownCommand(0xff)));
    }

    #[test]
    fn test_payload_length_mismatch() {
        let mut session = established_session([0x11, 0x22, 0x33, 0x44]);
        // В заголовке заявлено 4 байта (0004), а по факту передано 2 байта (aabb)
        let result = process_encrypted_command(&mut session, "01010004aabb");
        assert_eq!(
            result,
            Err(CryptoError::PayloadLengthMismatch {
                expected: 4,
                actual: 2,
            })
        );
    }

    #[test]
    fn test_error_display() {
        let err = CryptoError::InvalidHexChar(b'z');
        assert_eq!(err.to_string(), "Недопустимый HEX-символ: 122");
    }
}

/*
===============================================================================
ДЛЯ ЧЕГО ЭТО ВСЁ: АРХИТЕКТУРНЫЙ СМЫСЛ МОДУЛЯ `meridian_prime`
===============================================================================
В реальных криптографических протоколах (TLS, WireGuard, Noise) приём сообщения
из сети никогда не сводится к одной функции «расшифровать». Это многоступенчатый
конвейер проверок, где каждый следующий шаг разрешён только после прохождения
предыдущего:
1. Контроль состояния канала: нельзя расшифровывать трафик до завершения рукопожатия.
2. Транспортное декодирование: HEX-эфир переводится в сырые байты (отсекаем мусор и обрывы).
3. Валидация структуры пакета: проверяем длину, версию, команду и границы груза.
4. Криптографическая обработка: расшифровываем проверенный груз сессионным ключом.

`meridian_prime` объединяет три изолированных модуля (`caucasus_citadels`, `bunker_ural`,
`albion_shipyards`) в единый шлюз: сбой на любом рубеже мгновенно прерывает цепочку
и возвращает точную типизированную диагностику.

===============================================================================
ЧТО ДЕЛАЕТ КАЖДАЯ ФУНКЦИЯ ВНУТРИ КОНВЕЙЕРА
===============================================================================
* `session.transition(Event::SendData)` (из `caucasus_citadels`) — проверяет по таблице
  переходов конечного автомата, разрешена ли передача данных в текущей фазе сессии
  (`Init`, `Handshaking` или `Closed` блокируют операцию сразу на входе).
* `match session.state` — безопасно вскрывает состояние `SessionState::Established`
  и достаёт из него 4-байтовый ключ шифрования. При любом другом состоянии срабатывает
  аварийный выход `return Err(...)`.
* `hex_to_bytes(hex_packet)` (из `bunker_ural`) — проверяет чётность длины HEX-строки,
  нарезает её на пары символов (`chunks_exact(2)`), переводит каждый символ в полубайт
  (`0..=15`) и склеивает их побитовым сдвигом `(high << 4) | low` в `Vec<u8>`.
* `parse_packet(&raw)` (из `albion_shipyards`) — разбирает бинарный пакет по принципу
  Zero-Copy (без выделения новой памяти под груз): проверяет минимальную длину 4 байта,
  версию (`0x01`), код команды (`0x01..=0x03`), считывает 2-байтовую длину груза в порядке
  Big Endian и возвращает структуру `Packet<'a>` со ссылкой-срезом `&raw[4..]`.
* `xor_stream(packet.payload, &session_key)` (из `bunker_ural`) — проверяет, что ключ не
  пустой, и побайтово накладывает циклический ключ на зашифрованный срез
  (`data[i] ^ key[i % key.len()]`), возвращая расшифрованный вектор байтов приказа.

===============================================================================
ЧТО ДАЮТ ТИПИЗИРОВАННЫЕ ОШИБКИ (`CryptoError`) И КАК МЫ ИХ ПОСТРОИЛИ
===============================================================================
Замена текстовых строк `&'static str` на `enum CryptoError` даёт:
1. Программную реакцию: вызывающий код может сделать `match err` и по-разному
   отреагировать на сбой (перезапустить рукопожатие при `InvalidSessionState` или
   запросить повтор пакета при `InvalidHexChar`).
2. Сохранение «улик»: варианты с данными (`InvalidHexChar(u8)`, `UnsupportedVersion(u8)`,
   `PacketTooShort { actual, min }`) переносят внутри конкретный сбойный байт или длину.
3. Сквозной проброс через `?`: перевод `bunker_ural` и `albion_shipyards` на единый
   `CryptoError` убрал дублирование кода и позволил стыковать функции напрямую через `?`.

Как устроены ошибки в Rust (три обязательных слоя):
* Слой 1 — `#[derive(Debug, PartialEq, Eq)] pub enum CryptoError`: сам справочник сбоев,
  позволяющий сравнивать ошибки в тестах (`assert_eq!`) и выводить их в отладке (`{:?}`).
* Слой 2 — `impl std::fmt::Display for CryptoError`: через метод `fmt` и макрос `write!`
  учит Rust превращать варианты `enum` в читаемый человеческий текст (`{}` и `.to_string()`).
* Слой 3 — `impl std::error::Error for CryptoError {}`: пустой маркерный трейт (требует
  `Debug` + `Display`), который официально регистрирует `CryptoError` как стандартную
  ошибку Rust для работы с `Box<dyn Error>`, `main() -> Result<...>` и внешними крейтами.

===============================================================================
ОБЩИЕ ПРАВИЛА И СУТЬ ТЕХНОЛОГИИ (ПАМЯТКА)
===============================================================================
1. Правило стандартной ошибки в Rust: полноценная кастомная ошибка всегда состоит из трёх
   частей: `#[derive(Debug)] enum MyError` + `impl Display for MyError` +
   `impl std::error::Error for MyError {}`.
2. Правило единого типа в `let ... = match`: переменная в Rust имеет строго один тип,
   поэтому все ветки `match` при присваивании обязаны возвращать один и тот же тип. Чтобы
   прервать всю функцию изнутри ветки (`_ => return Err(...)`), используется `return` —
   он имеет системный тип `!` (Never type), который гарантирует компилятору, что до
   создания и заполнения переменной дело никогда не дойдёт.
3. Правило оператора `?` и `.map_err(...)`: знак `?` распаковывает `Ok(val)` или сразу
   делает `return Err(e)` из всей функции. Если вызываемая функция возвращает чужой тип
   ошибки (как `session.transition` возвращал `&'static str`), перед `?` ставится
   переходник `.map_err(|_| MyError::Variant)?`, переупаковывающий чужую ошибку в единый
   тип текущей функции.
4. Принцип конвейерной валидации (Parse, don't validate): сырые данные из внешнего мира
   проходят от самых дешёвых проверок (состояние сессии, чётность длины) к структурным
   (заголовок, границы срезов) и только в конце попадают в криптографическую обработку.
5. Принцип единого контракта ошибок (DRY): смежные модули одного проекта должны возвращать
   общий `enum` ошибок вместо локальных строк — это исключает дублирование логики и
   превращает сборку сложных сценариев в линейную цепочку вызовов с `?`.
===============================================================================
*/
