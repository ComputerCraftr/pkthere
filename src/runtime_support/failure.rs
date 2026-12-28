use crate::authority::AuditedOperationScope;
use crate::authority::OperationId::Formatting;
use std::fmt::{self, Write as _};
use std::panic::Location;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuntimeFailureClass {
    FatalInvariant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BoundedFailureMessage<const CAPACITY: usize = 96> {
    bytes: [u8; CAPACITY],
    len: u16,
}

impl<const CAPACITY: usize> BoundedFailureMessage<CAPACITY> {
    pub(crate) const REPORTING_FAILED: Self = Self::from_static("panic reporting failed");

    pub(crate) const fn from_static(message: &'static str) -> Self {
        let bytes = message.as_bytes();
        let mut output = [0_u8; CAPACITY];
        let mut index = 0;
        while index < bytes.len() && index < output.len() {
            output[index] = bytes[index];
            index += 1;
        }
        Self {
            bytes: output,
            len: u16::from_le_bytes([index.to_le_bytes()[0], index.to_le_bytes()[1]]),
        }
    }

    pub(crate) fn new(arguments: fmt::Arguments<'_>) -> Self {
        let Ok(formatting) = AuditedOperationScope::enter(Formatting) else {
            return Self::REPORTING_FAILED;
        };
        let mut message = Self {
            bytes: [0; CAPACITY],
            len: 0,
        };
        if message.write_fmt(arguments).is_err() {
            formatting.terminal_release();
            return Self::REPORTING_FAILED;
        }
        formatting.terminal_release();
        message
    }

    pub(crate) fn as_str(&self) -> &str {
        let Some(bytes) = self.bytes.get(..usize::from(self.len)) else {
            return "invalid failure text";
        };
        match std::str::from_utf8(bytes) {
            Ok(message) => message,
            Err(_) => "invalid failure text",
        }
    }
}

impl<const CAPACITY: usize> fmt::Write for BoundedFailureMessage<CAPACITY> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let available = self.bytes.len().saturating_sub(usize::from(self.len));
        let mut copy_len = available.min(value.len());
        while !value.is_char_boundary(copy_len) {
            copy_len = copy_len.saturating_sub(1);
        }
        let end = usize::from(self.len) + copy_len;
        if let Some(destination) = self.bytes.get_mut(usize::from(self.len)..end) {
            let Some(source) = value.as_bytes().get(..copy_len) else {
                return Err(fmt::Error);
            };
            destination.copy_from_slice(source);
            self.len = u16::try_from(end).map_err(|_| fmt::Error)?;
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

impl<const CAPACITY: usize> From<&'static str> for BoundedFailureMessage<CAPACITY> {
    fn from(message: &'static str) -> Self {
        Self::from_static(message)
    }
}

impl<const CAPACITY: usize> fmt::Debug for BoundedFailureMessage<CAPACITY> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("BoundedFailureMessage")
            .field(&self.as_str())
            .finish()
    }
}

impl<const CAPACITY: usize> fmt::Display for BoundedFailureMessage<CAPACITY> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RuntimeFailure {
    pub(crate) class: RuntimeFailureClass,
    pub(crate) message: BoundedFailureMessage,
    source: &'static Location<'static>,
}

impl RuntimeFailure {
    #[track_caller]
    pub(crate) const fn fatal_static(message: &'static str) -> Self {
        Self {
            class: RuntimeFailureClass::FatalInvariant,
            message: BoundedFailureMessage::from_static(message),
            source: Location::caller(),
        }
    }

    #[track_caller]
    pub(crate) fn fatal(arguments: fmt::Arguments<'_>) -> Self {
        Self {
            class: RuntimeFailureClass::FatalInvariant,
            message: BoundedFailureMessage::new(arguments),
            source: Location::caller(),
        }
    }

    pub(crate) const fn source_file(&self) -> &'static str {
        self.source.file()
    }

    pub(crate) const fn source_line(&self) -> u32 {
        self.source.line()
    }
}

impl fmt::Display for RuntimeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.class, self.message)
    }
}

impl std::error::Error for RuntimeFailure {}

#[cfg(test)]
mod tests {
    use super::RuntimeFailure;

    #[test]
    fn compact_failure_provenance_preserves_the_actual_caller() {
        let static_line = line!() + 1;
        let static_failure = RuntimeFailure::fatal_static("static operation failure");
        assert_eq!(static_failure.source_file(), file!());
        assert_eq!(static_failure.source_line(), static_line);

        let formatted_line = line!() + 1;
        let formatted_failure = RuntimeFailure::fatal(format_args!("operation {}", 7));
        assert_eq!(formatted_failure.source_file(), file!());
        assert_eq!(formatted_failure.source_line(), formatted_line);
        assert_eq!(formatted_failure.message.as_str(), "operation 7");
    }
}
