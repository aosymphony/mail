//! The release this binary was built from (`--version`): the checkout's
//! cohort tag, exported as `AO_RELEASE` (command_spec::release).

fn main() {
    command_spec::release::stamp();
}
