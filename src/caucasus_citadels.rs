// Автоматически генерируем вывод в консоль (Debug) и сравнение (PartialEq, Eq) для тестов.
#[derive(Debug, PartialEq, Eq)]
// Перечисление всех возможных состояний (этапов жизни) нашего защищённого канала связи.
pub enum SessionState {
    // Начальное состояние: канал только создан, рукопожатие ещё не начиналось.
    Init,
    // Идёт рукопожатие: мы отправили число nonce и храним его внутри состояния, ожидая ответа.
    Handshaking { nonce: u64 },
    // Связь защищена: рукопожатие прошло успешно, внутри состояния хранится 4-байтовый ключ.
    Established { session_key: [u8; 4] },
    // Финальное состояние: канал закрыт навсегда, ключ уничтожен, воскресить сессию нельзя.
    Closed,
}

// Автоматически генерируем вывод и сравнение для событий.
#[derive(Debug, PartialEq, Eq)]
// Перечисление всех внешних команд/сигналов, которые могут прилететь в автомат.
pub enum Event {
    // Команда начать рукопожатие и запомнить проверочное число (nonce).
    StartHandshake(u64),
    // Сигнал о завершении рукопожатия: несёт ответное число expected_nonce и сессионный ключ.
    CompleteHandshake { expected_nonce: u64, key: [u8; 4] },
    // Попытка отправить полезные данные по каналу.
    SendData,
    // Команда закрыть сессию.
    Close,
}

// Структура-контейнер самого автомата сессии.
#[derive(Debug, PartialEq, Eq)]
pub struct Session {
    // Текущее состояние автомата (единственное поле, хранящее статус и данные текущего этапа).
    pub state: SessionState,
}

// Реализация методов для структуры Session.
impl Session {
    // Конструктор: создаёт новую сессию строго в начальном состоянии Init.
    pub fn new() -> Self {
        Self {
            state: SessionState::Init,
        }
    }

    // Главный двигатель переходов: принимает изменяемую ссылку на сессию и входящее событие.
    pub fn transition(&mut self, event: Event) -> Result<(), &'static str> {
        // Сопоставляем сразу пару (текущее состояние по ссылке, пришедшее событие по значению).
        match (&self.state, event) {
            // 1. Из Init разрешено начать рукопожатие: запоминаем nonce и переходим в Handshaking.
            (SessionState::Init, Event::StartHandshake(nonce)) => {
                self.state = SessionState::Handshaking { nonce };
                Ok(())
            }
            // 2. Из Init разрешено сразу закрыть сессию до начала общения.
            (SessionState::Init, Event::Close) => {
                self.state = SessionState::Closed;
                Ok(())
            }
            // 3. В состоянии Handshaking пришло подтверждение: достаём оба числа и ключ.
            (
                SessionState::Handshaking { nonce },
                Event::CompleteHandshake {
                    expected_nonce,
                    key,
                },
            ) => {
                // Разыменовываем ссылку *nonce и сверяем с присланным expected_nonce.
                if *nonce == expected_nonce {
                    // Если числа совпали — переходим в Established и сохраняем сессионный ключ.
                    self.state = SessionState::Established { session_key: key };
                    Ok(())
                } else {
                    // Если числа не совпали — состояние не меняем и возвращаем ошибку.
                    Err("Неверный nonce при завершении рукопожатия")
                }
            }
            // 4. Из Handshaking можно принудительно закрыть сессию (значение nonce нам неважно).
            (SessionState::Handshaking { .. }, Event::Close) => {
                self.state = SessionState::Closed;
                Ok(())
            }
            // 5. В Established разрешено отправлять данные; само состояние остаётся прежним.
            (SessionState::Established { .. }, Event::SendData) => Ok(()),
            // 6. Из Established можно штатно закрыть сессию (старый ключ при этом уничтожится).
            (SessionState::Established { .. }, Event::Close) => {
                self.state = SessionState::Closed;
                Ok(())
            }
            // 7. Всё остальное (оставшиеся 10 комбинаций, включая любые события из Closed) — запрещено.
            _ => Err("Недопустимый переход состояния"),
        }
    }
}

// Реализация стандартного трейта Default (второй стандартный вход в Session::new()).
impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normal_lifecycle() {
        let mut session = Session::new();
        assert_eq!(session.state, SessionState::Init);

        assert!(session.transition(Event::StartHandshake(42)).is_ok());
        assert_eq!(session.state, SessionState::Handshaking { nonce: 42 });

        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 42,
                    key: [1, 2, 3, 4],
                })
                .is_ok()
        );
        assert_eq!(
            session.state,
            SessionState::Established {
                session_key: [1, 2, 3, 4]
            }
        );

        assert!(session.transition(Event::SendData).is_ok());
        assert_eq!(
            session.state,
            SessionState::Established {
                session_key: [1, 2, 3, 4]
            }
        );

        assert!(session.transition(Event::Close).is_ok());
        assert_eq!(session.state, SessionState::Closed);
    }

    #[test]
    fn test_premature_actions() {
        let mut session = Session::new();

        // Из Init нельзя сразу слать данные или завершать рукопожатие
        assert!(session.transition(Event::SendData).is_err());
        assert_eq!(session.state, SessionState::Init);

        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 42,
                    key: [1, 2, 3, 4],
                })
                .is_err()
        );
        assert_eq!(session.state, SessionState::Init);

        // Из Handshaking нельзя слать данные
        assert!(session.transition(Event::StartHandshake(42)).is_ok());
        assert!(session.transition(Event::SendData).is_err());
        assert_eq!(session.state, SessionState::Handshaking { nonce: 42 });
    }

    #[test]
    fn test_invalid_nonce_in_handshake() {
        let mut session = Session::new();
        assert!(session.transition(Event::StartHandshake(42)).is_ok());

        // Подмена nonce (99 вместо 42)
        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 99,
                    key: [9, 9, 9, 9],
                })
                .is_err()
        );

        // Состояние не должно измениться
        assert_eq!(session.state, SessionState::Handshaking { nonce: 42 });
    }

    #[test]
    fn test_rehandshake_attack_blocked() {
        let mut session = Session::new();
        assert!(session.transition(Event::StartHandshake(42)).is_ok());
        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 42,
                    key: [1, 2, 3, 4],
                })
                .is_ok()
        );

        // Попытка повторного рукопожатия или подмены ключа в Established
        assert!(session.transition(Event::StartHandshake(100)).is_err());
        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 42,
                    key: [9, 9, 9, 9],
                })
                .is_err()
        );

        // Старый ключ должен сохраниться
        assert_eq!(
            session.state,
            SessionState::Established {
                session_key: [1, 2, 3, 4]
            }
        );
    }

    #[test]
    fn test_closed_is_irreversible() {
        let mut session = Session::new();
        assert!(session.transition(Event::Close).is_ok());
        assert_eq!(session.state, SessionState::Closed);

        // Ни одно событие не может воскресить закрытую сессию
        assert!(session.transition(Event::StartHandshake(42)).is_err());
        assert_eq!(session.state, SessionState::Closed);

        assert!(
            session
                .transition(Event::CompleteHandshake {
                    expected_nonce: 42,
                    key: [1, 2, 3, 4],
                })
                .is_err()
        );
        assert_eq!(session.state, SessionState::Closed);

        assert!(session.transition(Event::SendData).is_err());
        assert_eq!(session.state, SessionState::Closed);

        assert!(session.transition(Event::Close).is_err());
        assert_eq!(session.state, SessionState::Closed);
    }
}

// ============================================================================
// ОБЩИЕ ПРАВИЛА И СУТЬ ТЕХНОЛОГИИ (ПАМЯТКА)
// ============================================================================
//
// 0. ДЛЯ ЧЕГО НУЖНА ЭТА ТЕХНОЛОГИЯ И ГДЕ ПРИМЕНЯЕТСЯ (КОНЕЧНЫЕ АВТОМАТЫ / FSM):
//    Конечный автомат (Finite State Machine) — это строгий диспетчер этапов
//    жизни протокола, который гарантирует правильный порядок действий и делает
//    невозможные состояния физически недостижимыми в памяти:
//    - Зачем нужен: в сетевом обмене пакеты могут прийти не по порядку,
//      повторно или от злоумышленника. Автомат не даёт отправлять/читать
//      секретные данные до завершения рукопожатия, запрещает подменять ключ
//      посреди сеанса и уничтожает ключ при закрытии канала (когда состояние
//      `Established { session_key }` меняется на `Closed`, ключ исчезает из
//      памяти структуры).
//    - Где применяется в реальном мире: лежит в ядре всех защищённых сетевых
//      протоколов и крипто-библиотек — TLS 1.3 / HTTPS (`rustls`), VPN-туннелей
//      (`WireGuard`), `Noise Protocol`, `QUIC` и `SSH`, защищая их от логических
//      уязвимостей вроде пропущенной проверки подлинности или Replay-атак.
//
// 1. ЗАЧЕМ НУЖНЫ ВСЕ 7 ВЕТОК В `match`:
//    - Ветка 1 `(Init, StartHandshake(nonce))`: Единственный легальный запуск
//      связи. Сохраняет одноразовое число `nonce` внутри состояния для защиты от
//      повторного проигрывания старых перехваченных пакетов (Replay-атак).
//    - Ветка 2 `(Init, Close)`: Позволяет отменить и закрыть канал ещё до начала
//      рукопожатия, если клиент передумал или вышел таймаут.
//    - Ветка 3 `(Handshaking { nonce }, CompleteHandshake { .. })`: Главный рубеж
//      проверки. Если `*nonce == expected_nonce`, состояние `Handshaking`
//      уничтожается, а на его месте рождается `Established` с сессионным ключом.
//      Если числа не совпали — возвращается `Err`, а состояние остаётся прежним.
//    - Ветка 4 `(Handshaking { .. }, Close)`: Обрыв зависшего или неудачного
//      рукопожатия, чтобы полуоткрытые сессии не висели в памяти вечно.
//    - Ветка 5 `(Established { .. }, SendData)`: Рабочий режим. Только здесь
//      ключ гарантированно существует, поэтому разрешена передача данных без
//      изменения текущего состояния.
//    - Ветка 6 `(Established { .. }, Close)`: Штатное завершение сеанса. При
//      переходе в `Closed` старое значение `Established { session_key }`
//      перезаписывается, и ключ физически исчезает из структуры в памяти.
//    - Ветка 7 `_ => Err(...)`: Жёсткий фаервол (принцип Default Deny — «всё, что
//      явно не разрешено, запрещено»). Ловит все оставшиеся 10 комбинаций:
//      попытки слать данные до рукопожатия, подменить ключ посреди сеанса или
//      воскресить мёртвый канал после `Closed`.
//
// 2. ЧТО ТАКОЕ `*nonce` (ОПЕРАТОР РАЗЫМЕНОВАНИЯ):
//    В кортеже `match (&self.state, event)` первый элемент передан по ссылке
//    (`&self.state`), поэтому поле `nonce`, извлечённое из него, получает тип
//    `&u64` (ссылка на число). Второй элемент `event` передан по значению,
//    поэтому `expected_nonce` имеет тип `u64` (само число). Rust запрещает
//    сравнивать ссылку с числом (`&u64 == u64`), поэтому звёздочка `*nonce`
//    идёт по ссылке и достаёт само число `u64` для корректного сравнения.
//
// 3. ЧТО ЗНАЧИТ `{ .. }` В ШАБЛОНАХ `Handshaking { .. }` И `Established { .. }`:
//    Две точки внутри фигурных скобок означают: «Нам сейчас неважно, какие
//    именно значения лежат в полях этого варианта (`nonce` или `session_key`),
//    нам важен сам факт, что автомат находится именно в этом состоянии». Это
//    избавляет от необходимости объявлять неиспользуемые переменные.
//
// 4. ПОДСТАНОВОЧНЫЙ ЗНАК `_` В `match` («ПЫЛЕСОС» ДЛЯ СОСТОЯНИЙ `enum`):
//    Символ `_` в `match` по `enum` не просто отсеивает лишние числа — он
//    молча проглатывает абсолютно все оставшиеся комбинации, закрывая проверку
//    компилятора на полноту (`exhaustiveness checking`). В матрице переходов мы
//    используем его осознанно как «белый список»: прописываем только разрешённые
//    маршруты, а всё остальное автоматически блокируем веткой `_ => Err(...)`.
