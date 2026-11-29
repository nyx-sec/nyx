use criterion::{criterion_group, criterion_main};

mod file;
mod repository;

criterion_group!(pipeline, file::bench, repository::bench);
criterion_main!(pipeline);
