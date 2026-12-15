use metrics::{counter, describe_counter};

/// Describes the metrics of this crate, and starts the series that alerts watch at 0, because
/// `increase()` cannot see a series that is born at 1. Call it after installing the recorder.
pub fn describe_metrics() {
  describe_counter!("dbsc_registrations_total", "DBSC registrations by result.");
  describe_counter!(
    "dbsc_refreshes_total",
    "DBSC refresh requests by result. bad_signature means a client used a live session id without its key."
  );
  describe_counter!(
    "dbsc_skipped_total",
    "Requests on which the browser reported that it could not refresh the bound cookie, by reason."
  );
  counter!("dbsc_refreshes_total", "result" => "bad_signature").increment(0);
}
