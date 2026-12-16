use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use tower::{Layer, Service};
use tracing::{error, info};

use crate::{Bound, Dbsc};

/// Rejects with 401 the requests of a device bound app session that come without a valid bound
/// cookie, so the routes behind it need no check of their own. Requests without an app session,
/// and those of app sessions that never registered, pass.
///
/// `binding` finds the app session of a request, the same binding that started the registration.
/// Put the layer inside `DbscLayer`, and inside the layer that gives the request its app session.
#[derive(Clone)]
pub struct RequireBoundLayer<F> {
  binding: F,
}

impl<F> RequireBoundLayer<F>
where
  F: Fn(&Request) -> Option<String> + Clone + Send + Sync + 'static,
{
  pub fn new(binding: F) -> Self {
    Self { binding }
  }
}

impl<I, F: Clone> Layer<I> for RequireBoundLayer<F> {
  type Service = RequireBound<I, F>;

  fn layer(&self, inner: I) -> Self::Service {
    RequireBound {
      binding: self.binding.clone(),
      inner,
    }
  }
}

#[derive(Clone)]
pub struct RequireBound<I, F> {
  binding: F,
  inner: I,
}

impl<I, F> Service<Request> for RequireBound<I, F>
where
  I: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
  I::Future: Send + 'static,
  F: Fn(&Request) -> Option<String> + Clone + Send + Sync + 'static,
{
  type Response = Response;
  type Error = Infallible;
  type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

  fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
    self.inner.poll_ready(cx)
  }

  fn call(&mut self, request: Request) -> Self::Future {
    let dbsc = request.extensions().get::<Dbsc>().cloned();
    let binding = (self.binding)(&request);
    // The clone that was polled ready serves this request.
    let clone = self.inner.clone();
    let mut inner = std::mem::replace(&mut self.inner, clone);
    Box::pin(async move {
      // Checked first, so that a wrong layer order shows up without a logged in user too.
      let Some(dbsc) = dbsc else {
        error!("RequireBoundLayer is not inside DbscLayer");
        return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
      };
      let Some(binding) = binding else {
        return inner.call(request).await;
      };
      match dbsc.bound(&binding).await {
        Ok(Bound::Valid | Bound::NotRegistered) => inner.call(request).await,
        Ok(Bound::Invalid) => {
          info!("the app session is device bound, but the request has no valid bound cookie");
          Ok(StatusCode::UNAUTHORIZED.into_response())
        }
        Err(e) => {
          error!(error = %e, "cannot check the device bound session");
          Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
      }
    })
  }
}
