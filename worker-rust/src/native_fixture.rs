//! Reversible byte replacement inside a freshly created private fixture only.
//! Never opens an installed Worker, executes an artifact or writes trust records.
use crate::{
    private_state::FixtureHome,
    release::{
        InstalledTrust, MAX_RELEASE_ARTIFACT, ReleaseBytes, ReleasePins, hash, verify_linux_amd64,
    },
    resource::Cancellation,
};
use std::{fs::File, io, path::Path};

const CURRENT: &str = "synthetic-current.data";
const RECOVERY: &str = "synthetic-recovery.data";
const CANDIDATE: &str = "synthetic-candidate.data";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacementState {
    Prepared,
    Replaced,
    Restored,
    Quarantined,
}

pub struct FixtureReplacement {
    home: FixtureHome,
    _owner: File,
    old_hash: String,
    candidate_hash: String,
    state: ReplacementState,
}

fn invalid(code: &'static str) -> io::Error {
    io::Error::other(code)
}

impl FixtureReplacement {
    /// Verify all supplied bytes and pins before making a disposable directory.
    /// Release-sized private data uses the same atomic writer without changing MCP limits.
    pub fn prepare(
        previous: &[u8],
        previous_pin: &str,
        installed: &InstalledTrust<'_>,
        approved: &ReleasePins<'_>,
        candidate: &ReleaseBytes<'_>,
        cancel: &Cancellation,
    ) -> io::Result<Self> {
        cancel.check()?;
        if previous.is_empty()
            || candidate.linux_amd64.is_empty()
            || previous.len() > MAX_RELEASE_ARTIFACT
            || candidate.linux_amd64.len() > MAX_RELEASE_ARTIFACT
            || hash(previous) != previous_pin
        {
            return Err(invalid("WORKER_FIXTURE_ARTIFACT_INVALID"));
        }
        verify_linux_amd64(installed, approved, candidate)?;
        let home = FixtureHome::create()?;
        let owner = home.acquire_owner()?;
        let staged = (|| -> io::Result<()> {
            home.root()
                .write_release_bytes(CURRENT, previous, cancel, true)?;
            home.root()
                .write_release_bytes(RECOVERY, previous, cancel, true)?;
            home.root()
                .write_release_bytes(CANDIDATE, candidate.linux_amd64, cancel, true)?;
            Ok(())
        })();
        if let Err(error) = staged {
            // Only a fixture path is reported. Preserve any uncertain staging
            // evidence; never automatically repeat or adopt an existing path.
            return Err(io::Error::other(format!(
                "fixture staging failed at {}: {error}",
                home.path().display()
            )));
        }
        let fixture = Self {
            home,
            _owner: owner,
            old_hash: previous_pin.into(),
            candidate_hash: hash(candidate.linux_amd64),
            state: ReplacementState::Prepared,
        };
        fixture.validate(CURRENT, &fixture.old_hash)?;
        fixture.validate(RECOVERY, &fixture.old_hash)?;
        fixture.validate(CANDIDATE, &fixture.candidate_hash)?;
        Ok(fixture)
    }

    pub fn state(&self) -> ReplacementState {
        self.state
    }
    pub fn path(&self) -> &Path {
        self.home.path()
    }

    fn validate(&self, name: &str, pin: &str) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.home.check()?;
        let bytes = self.home.root().read_private(name, MAX_RELEASE_ARTIFACT)?;
        if hash(&bytes) != pin {
            return Err(invalid("WORKER_FIXTURE_ARTIFACT_CHANGED"));
        }
        Ok(bytes)
    }

    pub fn replace(&mut self, cancel: &Cancellation) -> io::Result<()> {
        if self.state != ReplacementState::Prepared {
            return Err(invalid("WORKER_FIXTURE_REPLACEMENT_STATE"));
        }
        cancel.check()?;
        self.state = ReplacementState::Quarantined;
        self.validate(CURRENT, &self.old_hash)?;
        self.validate(RECOVERY, &self.old_hash)?;
        let next = self.validate(CANDIDATE, &self.candidate_hash)?;
        self.home
            .root()
            .write_release_bytes(CURRENT, &next, cancel, false)?;
        self.validate(CURRENT, &self.candidate_hash)?;
        self.state = ReplacementState::Replaced;
        Ok(())
    }

    /// Explicit recovery, never an automatic retry. Refuse to overwrite an
    /// unknown current artifact or use altered recovery bytes.
    pub fn rollback(&mut self, cancel: &Cancellation) -> io::Result<()> {
        if !matches!(
            self.state,
            ReplacementState::Replaced | ReplacementState::Quarantined
        ) {
            return Err(invalid("WORKER_FIXTURE_REPLACEMENT_STATE"));
        }
        cancel.check()?;
        self.state = ReplacementState::Quarantined;
        let previous = self.validate(RECOVERY, &self.old_hash)?;
        self.home.check()?;
        let current = self
            .home
            .root()
            .read_private(CURRENT, MAX_RELEASE_ARTIFACT)?;
        let observed = hash(&current);
        if observed == self.candidate_hash {
            self.home
                .root()
                .write_release_bytes(CURRENT, &previous, cancel, false)?;
        } else if observed != self.old_hash {
            return Err(invalid("WORKER_FIXTURE_ARTIFACT_CHANGED"));
        }
        self.validate(CURRENT, &self.old_hash)?;
        self.state = ReplacementState::Restored;
        Ok(())
    }

    /// Explicit test-fixture teardown after checking every retained artifact.
    /// Quarantined evidence is never deleted by this API or Drop.
    pub fn finish(self) -> io::Result<()> {
        let current = match self.state {
            ReplacementState::Prepared | ReplacementState::Restored => &self.old_hash,
            ReplacementState::Replaced => &self.candidate_hash,
            ReplacementState::Quarantined => {
                return Err(invalid("WORKER_FIXTURE_REPLACEMENT_STATE"));
            }
        };
        self.validate(CURRENT, current)?;
        self.validate(RECOVERY, &self.old_hash)?;
        self.validate(CANDIDATE, &self.candidate_hash)?;
        for name in [CURRENT, CANDIDATE, RECOVERY] {
            self.home
                .root()
                .remove_private(name, MAX_RELEASE_ARTIFACT)?;
        }
        Ok(())
    }
}
