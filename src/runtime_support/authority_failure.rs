use crate::authority::AuthorityError;
use crate::authority::AuthoritySpec;
use crate::authority::ControlPlaneCellGuardV1;
use crate::authority::ControlPlaneCellV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::{AuthorityMutex, AuthorityMutexGuard};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvariantError {
    authority: &'static str,
    cause: AuthorityError,
}

impl fmt::Display for InvariantError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} authority acquisition failed: {}",
            self.authority, self.cause
        )
    }
}

impl std::error::Error for InvariantError {}

pub(crate) trait AuthorityExclusiveV1<Tag, T>
where
    Tag: AuthoritySpec,
{
    type Guard<'a>: std::ops::DerefMut<Target = T>
    where
        Self: 'a,
        Tag: 'a,
        T: 'a;

    fn claim(&self) -> Result<Self::Guard<'_>, AuthorityError>;
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag, T> AuthorityExclusiveV1<Tag, T> for AuthorityMutex<Tag, T>
where
    Tag: AuthoritySpec,
{
    type Guard<'a>
        = AuthorityMutexGuard<'a, Tag, T>
    where
        Self: 'a,
        Tag: 'a,
        T: 'a;

    fn claim(&self) -> Result<Self::Guard<'_>, AuthorityError> {
        self.lock()
    }
}

impl<Tag, T> AuthorityExclusiveV1<Tag, T> for ControlPlaneCellV1<Tag, T>
where
    Tag: AuthoritySpec,
{
    type Guard<'a>
        = ControlPlaneCellGuardV1<'a, Tag, T>
    where
        Self: 'a,
        Tag: 'a,
        T: 'a;

    fn claim(&self) -> Result<Self::Guard<'_>, AuthorityError> {
        self.lock()
    }
}

impl<Tag, T, Owner> AuthorityExclusiveV1<Tag, T> for std::sync::Arc<Owner>
where
    Tag: AuthoritySpec,
    Owner: AuthorityExclusiveV1<Tag, T>,
{
    type Guard<'a>
        = Owner::Guard<'a>
    where
        Self: 'a,
        Tag: 'a,
        T: 'a;

    fn claim(&self) -> Result<Self::Guard<'_>, AuthorityError> {
        self.as_ref().claim()
    }
}

/// Claims registered protocol authority without recovering poisoned or busy
/// state. Control-plane cells fail rather than waiting on another owner.
#[track_caller]
pub(crate) fn lock_authority<'a, Tag, T, Owner>(
    owner: &'a Owner,
    authority: &'static str,
) -> Result<Owner::Guard<'a>, InvariantError>
where
    Tag: AuthoritySpec,
    Owner: AuthorityExclusiveV1<Tag, T>,
{
    match owner.claim() {
        Ok(guard) => Ok(guard),
        Err(lock_error) => {
            let error = InvariantError {
                authority,
                cause: lock_error,
            };
            super::publish_process_fatal(format_args!("{error}"));
            Err(error)
        }
    }
}

#[track_caller]
pub(crate) fn lock_authority_or_shutdown<'a, Tag, T, Owner>(
    owner: &'a Owner,
    authority: &'static str,
) -> Owner::Guard<'a>
where
    Tag: AuthoritySpec,
    Owner: AuthorityExclusiveV1<Tag, T>,
{
    match lock_authority(owner, authority) {
        Ok(guard) => guard,
        Err(error) => super::stop_poisoned_thread(error),
    }
}
