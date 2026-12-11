#![forbid(unsafe_code)]

mod cli;
mod render;
mod request;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::anyhow;
use clap::Parser;
use voidport_control::{Client, find_control_socket};

use crate::cli::{Cli, Command, ListenerCommand};

fn main() -> ExitCode {
    let arguments = Cli::parse();
    match run(&arguments) {
        Ok(success) => {
            if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("voidport-ctl: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: &Cli) -> anyhow::Result<bool> {
    let request = arguments.command.to_request()?;
    let socket = socket(arguments)?;
    let mut client = Client::connect(&socket)?;
    let answer = client.call(&request)?;

    if arguments.json {
        println!("{}", answer.line);
    } else {
        println!("{}", human(&arguments.command, &answer.response));
    }
    Ok(answer.as_error().is_none())
}

fn human(command: &Command, response: &voidport_control::Response) -> String {
    match command {
        Command::Listener(ListenerCommand::List) => render::render_listener_list(response),
        _ => render::render(response),
    }
}

fn socket(arguments: &Cli) -> anyhow::Result<PathBuf> {
    match &arguments.socket {
        Some(socket) => Ok(socket.clone()),
        None => find_control_socket()
            .map_err(|error| anyhow!("{error}; pass --socket PATH to name one")),
    }
}
