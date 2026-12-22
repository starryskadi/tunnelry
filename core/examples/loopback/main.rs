#[cfg(unix)]
mod unix;

fn main() {
    #[cfg(unix)]
    unix::main();
}
