// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use std::{net::UdpSocket, sync::mpsc};

const SUBMISSION_BATCH: usize = 128;
static DISPATCHER: Mutex<Option<Dispatcher>> = Mutex::new(None);

struct Dispatcher {
    incoming: mpsc::Sender<Connection>,
    wake: UdpSocket,
}

impl Dispatcher {
    fn start() -> io::Result<Self> {
        let receiver = UdpSocket::bind("127.0.0.1:0")?;
        let wake = UdpSocket::bind("127.0.0.1:0")?;
        receiver.connect(wake.local_addr()?)?;
        wake.connect(receiver.local_addr()?)?;
        receiver.set_nonblocking(true)?;
        wake.set_nonblocking(true)?;
        let (incoming, connections) = mpsc::channel();
        thread::Builder::new()
            .name("winsocks5-tcp".into())
            .spawn(move || internal(|| run(connections, receiver)))?;
        Ok(Self { incoming, wake })
    }

    fn wake(&self) {
        let _ = internal(|| self.wake.send(&[1]));
    }
}

pub(super) fn submit(connection: Connection) -> Result<()> {
    let mut dispatcher = DISPATCHER.lock().unwrap();
    if dispatcher.is_none() {
        match internal(Dispatcher::start) {
            Ok(started) => *dispatcher = Some(started),
            Err(error) => {
                drop(dispatcher);
                return connection.reject(super::error(error));
            }
        }
    }
    let worker = dispatcher.as_ref().unwrap();
    if let Err(mpsc::SendError(connection)) = worker.incoming.send(connection) {
        let stopped = dispatcher.take();
        drop(dispatcher);
        internal(|| drop(stopped));
        return connection.reject(WSAENOBUFS);
    }
    worker.wake();
    Ok(())
}

pub(super) fn wake() {
    if let Some(dispatcher) = DISPATCHER.lock().unwrap().as_ref() {
        let saved = last();
        dispatcher.wake();
        unsafe { WSASetLastError(saved) };
    }
}

struct Waiting {
    connection: Connection,
    events: i16,
}

fn add(active: &mut Vec<Waiting>, mut connection: Connection) {
    match connection.advance().map_err(error) {
        Ok(Some(events)) => active.push(Waiting { connection, events }),
        result => {
            let _ = connection.complete(result.map(|_| ()));
        }
    }
}

fn run(incoming: mpsc::Receiver<Connection>, wake: UdpSocket) {
    let mut active: Vec<Waiting> = Vec::new();
    let mut descriptors = Vec::new();
    let mut poll_wake = true;
    loop {
        if active.is_empty() {
            let Ok(connection) = incoming.recv() else {
                return;
            };
            add(&mut active, connection);
        }
        let mut batch = 0;
        for connection in incoming.try_iter().take(SUBMISSION_BATCH) {
            add(&mut active, connection);
            batch += 1;
        }
        if active.is_empty() {
            continue;
        }

        descriptors.clear();
        if poll_wake {
            descriptors.push(WSAPOLLFD {
                fd: wake.as_raw_socket() as _,
                events: POLLIN,
                revents: 0,
            });
        }
        descriptors.extend(active.iter().map(|job| job.connection.pollfd(job.events)));
        let timeout = if batch == SUBMISSION_BATCH {
            0
        } else {
            let deadline = active
                .iter()
                .map(|job| job.connection.deadline)
                .min()
                .unwrap();
            poll_timeout(deadline, Instant::now())
        };
        let rc = unsafe { WSAPoll(descriptors.as_mut_ptr(), descriptors.len() as u32, timeout) };
        if rc == SOCKET_ERROR {
            let err = last();
            for job in active.drain(..) {
                let _ = job.connection.complete(Err(err));
            }
            continue;
        }

        let offset = usize::from(poll_wake);
        if poll_wake {
            let events = descriptors[0].revents;
            if events & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                poll_wake = false;
            } else if events & POLLIN != 0 {
                let mut packet = [0];
                for _ in 0..SUBMISSION_BATCH {
                    if wake.recv(&mut packet).is_err() {
                        break;
                    }
                }
            }
        }
        for index in (0..active.len()).rev() {
            let connection = &mut active[index].connection;
            let result = if descriptors[index + offset].revents != 0 {
                connection.advance().map_err(error)
            } else {
                connection.check().map(|()| Some(active[index].events))
            };
            match result {
                Ok(Some(events)) => active[index].events = events,
                result => {
                    let _ = active
                        .swap_remove(index)
                        .connection
                        .complete(result.map(|_| ()));
                }
            }
        }
    }
}
